// Interfaces Layer: Multi-Protocol & Enterprise HTTP Router
// Handles:
//  - Cluster Peer Shard RPC (`/kfs/rpc/v1/shard/*`, `/kfs/rpc/v1/site/apply`)
//  - AWS STS `AssumeRoleWithWebIdentity` (`POST /`)
//  - S3 Select with AWS EventStream binary framing (`POST /{bucket}/{key}?select`)
//  - S3 Bucket Notifications (`?notification`) & Bucket Replication (`?replication`)
//  - WebDAV Gateway (`/dav/*`: OPTIONS, PROPFIND, MKCOL, GET, HEAD, PUT, DELETE, COPY, MOVE)
//  - OpenStack Keystone v3 (`/v3/auth/tokens`) & Swift API (`/swift/v1/*`)
//  - S3 Tables — Apache Iceberg REST Catalog (`/iceberg/v1/*`)
//  - S3 Vectors API (`/vectors/v1/*`)
//  - Enterprise Admin REST (`/kfs/admin/v1/pools*`, `/tiers*`, `/replication/sync`, `/site-replication/sync`, `/events/log`, `/sts/revoke`)

namespace protocol_router;

import std;
import os;
import json;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.iam_ctx;
import src.domain.enterprise_ctx;
import src.domain.raft_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.shard_store;
import src.infrastructure.peer_rpc;
import src.application.bucket_service;
import src.application.object_service;
import src.application.admin_service;
import src.application.enterprise_service;
import src.application.raft_service;
import src.interfaces.s3_xml;

struct EnterpriseCtx {
    region: u8[..31] = "us-east-1",
    root_access_key: u8[..63] = "kfsadmin",
    root_secret_key: u8[..127] = "kfsadmin123",
    cluster_secret: u8[..127] = "",
    oidc_secret: u8[..127] = "",
    oidc_jwk_cfg: u8[..255] = "",
    pool: shard_store::DrivePool = shard_store::DrivePool { .. },
    crypto: object_service::CryptoConfig = object_service::CryptoConfig { .. },
}

// ---------------------------------------------------------------------------
// Helpers: IEEE CRC32 (for AWS EventStream binary framing), XML/Form parsing
// ---------------------------------------------------------------------------

fn crc32_ieee(data: const u8[:]) -> u32 {
    var crc: u32 = 0xFFFFFFFF;
    for b in data {
        crc = crc ^ b;
        for _ in 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc = crc >> 1;
            }
        }
    }
    return crc ^ 0xFFFFFFFF;
}

fn put_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xFF) as! u8);
    out.push(((v >> 16) & 0xFF) as! u8);
    out.push(((v >> 8) & 0xFF) as! u8);
    out.push((v & 0xFF) as! u8);
}

fn append_es_hdr(buf: u8[>..]&, name: const u8[:], val: const u8[:]) {
    buf.push(name.len as! u8);
    buf.append(name);
    buf.push(7); // String header type = 7
    buf.push(((val.len >> 8) & 0xFF) as! u8);
    buf.push((val.len & 0xFF) as! u8);
    buf.append(val);
}

fn append_eventstream_msg(out: u8[>..]&, event_type: const u8[:], content_type: const u8[:],
                          payload: const u8[:]) {
    var hdrs: u8[>..] = [];
    append_es_hdr(hdrs, ":message-type", "event");
    append_es_hdr(hdrs, ":event-type", event_type);
    if content_type.len > 0 {
        append_es_hdr(hdrs, ":content-type", content_type);
    }
    let total_len: u32 = (12 + hdrs.len + payload.len + 4) as! u32;
    let hdr_len: u32 = hdrs.len as! u32;

    var msg: u8[>..] = [];
    put_be32(msg, total_len);
    put_be32(msg, hdr_len);
    let pcrc = crc32_ieee(msg[..8]);
    put_be32(msg, pcrc);
    msg.append(hdrs[..]);
    msg.append(payload);
    let mcrc = crc32_ieee(msg[..]);
    put_be32(msg, mcrc);
    out.append(msg[..]);
}

fn url_decode_form(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < raw.len {
        let c = raw[i];
        if c == '+' {
            out.push(' ');
            i += 1;
        } else if c == '%' && i + 2 < raw.len {
            let v, ok = parse_int(raw[i + 1..i + 3], 16);
            if ok { out.push(v as! u8); i += 3; }
            else { out.push(c); i += 1; }
        } else {
            out.push(c);
            i += 1;
        }
    }
}

fn form_param(body: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < body.len {
        let amp = find(body[pos..], "&");
        let end = if amp < 0 { body.len } else { pos + amp };
        let pair = body[pos..end];
        let eq = find(pair, "=");
        if eq > 0 && pair[..eq] == key {
            url_decode_form(pair[eq + 1..], out);
            return true;
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn safe_rel_segment(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 128 { return false; }
    if find(s, "..") >= 0 || find(s, "/") >= 0 || find(s, "\\") >= 0 { return false; }
    return true;
}

// ---------------------------------------------------------------------------
// 1. Inter-Node Cluster Peer RPC (`/kfs/rpc/v1/*`)
// ---------------------------------------------------------------------------

fn handle_cluster_rpc(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                      req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    let path = req.path[..];
    if !starts_with(path, "/kfs/rpc/v1/") { return false; }

    let got_auth = trim(kboot_http::req_header(req, "X-Kfs-Cluster-Auth"));
    if !peer_rpc::verify_cluster_auth(ectx.cluster_secret[..], req.method[..], path, req.body[..], got_auth) {
        kboot_http::resp_json(resp, 403, "{\"error\":\"cluster_auth_failed\"}");
        return true;
    }

    // Site Replication apply bundle
    if req.method[..] == "POST" && path == "/kfs/rpc/v1/site/apply" {
        var u_cnt: i64 = 0;
        var b_cnt: i64 = 0;
        let err = enterprise_service::cmd_apply_site_bundle(db, req.body[..], u_cnt, b_cnt);
        if kboot_ddd::is_err(err) {
            kboot_http::resp_json(resp, 400, "{\"error\":\"site_apply_failed\"}");
            return true;
        }
        var j: u8[>..] = [];
        format(j, "{\"users_synced\":", u_cnt, ",\"buckets_synced\":", b_cnt, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }

    // Remote Peer Shard RPC: /kfs/rpc/v1/shard/{drive_idx}/health  OR  /kfs/rpc/v1/shard/{drive_idx}/{p2}/{file}
    if !starts_with(path, "/kfs/rpc/v1/shard/") {
        kboot_http::resp_json(resp, 404, "{\"error\":\"unknown_rpc\"}");
        return true;
    }
    let rest = path[18..];
    let s1 = find(rest, "/");
    if s1 <= 0 { kboot_http::resp_empty(resp, 400); return true; }
    let didx, dok = parse_int(rest[..s1], 10);
    if !dok || didx < 0 || didx >= ectx.pool.drive_count {
        kboot_http::resp_empty(resp, 404);
        return true;
    }
    let drive_root = ectx.pool.drives[didx].path[..];
    if shard_store::is_remote_drive(drive_root) {
        kboot_http::resp_empty(resp, 400);
        return true;
    }
    let tail = rest[s1 + 1..];
    if tail == "health" {
        if is_dir(drive_root) {
            kboot_http::resp_empty(resp, 200);
        } else {
            kboot_http::resp_empty(resp, 503);
        }
        return true;
    }

    let s2 = find(tail, "/");
    if s2 <= 0 { kboot_http::resp_empty(resp, 400); return true; }
    let p2 = tail[..s2];
    let fname = tail[s2 + 1..];
    if !safe_rel_segment(p2) || !safe_rel_segment(fname) {
        kboot_http::resp_empty(resp, 400);
        return true;
    }
    var dir_p: u8[>..] = [];
    var file_p: u8[>..] = [];
    format(dir_p, drive_root, "/.kfs_shards/", p2);
    format(file_p, dir_p[..], "/", fname);

    let m = req.method[..];
    if m == "PUT" {
        if !is_dir(drive_root) || !shard_store::mkdir_p_local(dir_p[..]) {
            kboot_http::resp_empty(resp, 503);
            return true;
        }
        if !write_file_atomic(file_p[..], req.body[..]) {
            kboot_http::resp_empty(resp, 500);
            return true;
        }
        kboot_http::resp_empty(resp, 200);
        return true;
    }
    if m == "GET" {
        var raw: u8[>..] = [];
        if !is_dir(drive_root) || !file_exists(file_p[..]) || !read_file(file_p[..], raw) {
            kboot_http::resp_empty(resp, 404);
            return true;
        }
        kboot_http::resp_bytes(resp, 200, "application/octet-stream", raw[..]);
        return true;
    }
    if m == "DELETE" {
        let _ = delete_file(file_p[..]);
        kboot_http::resp_empty(resp, 204);
        return true;
    }
    kboot_http::resp_empty(resp, 405);
    return true;
}

// ---------------------------------------------------------------------------
// 1b. Raft Consensus RPC (`/kfs/raft/v1/vote`, `/append`, `/status`)
// ---------------------------------------------------------------------------

fn handle_raft_rpc(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                   raft_state: raft_service::RaftNodeState&,
                   req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    let path = req.path[..];
    if !starts_with(path, "/kfs/raft/v1/") { return false; }

    if req.method[..] == "GET" && path == "/kfs/raft/v1/status" {
        let ah = trim(kboot_http::req_header(req, "Authorization"));
        let got_auth = trim(kboot_http::req_header(req, "X-Kfs-Cluster-Auth"));
        let ok_bearer = starts_with(ah, "Bearer ") && kboot_auth::ct_eq(trim(ah[7..]), ectx.root_secret_key[..]);
        let ok_hmac = peer_rpc::verify_cluster_auth(ectx.cluster_secret[..], "GET", path, "", got_auth);
        if !ok_bearer && !ok_hmac {
            kboot_http::resp_json(resp, 403, "{\"error\":\"raft_auth_failed\"}");
            return true;
        }
        var out: u8[>..] = [];
        raft_service::qry_raft_status_json(db, raft_state, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    let got_auth = trim(kboot_http::req_header(req, "X-Kfs-Cluster-Auth"));
    if !peer_rpc::verify_cluster_auth(ectx.cluster_secret[..], req.method[..], path, req.body[..], got_auth) {
        kboot_http::resp_json(resp, 403, "{\"error\":\"raft_auth_failed\"}");
        return true;
    }
    if req.method[..] == "POST" && path == "/kfs/raft/v1/vote" {
        var out: u8[>..] = [];
        raft_service::handle_request_vote(db, raft_state, req.body[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if req.method[..] == "POST" && path == "/kfs/raft/v1/append" {
        var out: u8[>..] = [];
        raft_service::handle_append_entries(db, raft_state, req.body[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    kboot_http::resp_json(resp, 404, "{\"error\":\"unknown_raft_rpc\"}");
    return true;
}

// ---------------------------------------------------------------------------
// 2. AWS STS `AssumeRoleWithWebIdentity` (`POST /`)
// ---------------------------------------------------------------------------

fn handle_sts(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
              req: const kboot_http::Request&, resp: kboot_http::Response&,
              req_id: const u8[:]) -> bool {
    if req.method[..] != "POST" || req.path[..] != "/" { return false; }
    var action: u8[>..] = [];
    if !kboot_http::req_query(req, "Action", action) {
        let _ = form_param(req.body[..], "Action", action);
    }
    if action[..] != "AssumeRoleWithWebIdentity" { return false; }

    var token: u8[>..] = [];
    if !kboot_http::req_query(req, "WebIdentityToken", token) {
        let _ = form_param(req.body[..], "WebIdentityToken", token);
    }
    var dur_s: u8[>..] = [];
    if !kboot_http::req_query(req, "DurationSeconds", dur_s) {
        let _ = form_param(req.body[..], "DurationSeconds", dur_s);
    }
    let dur, ok_d = parse_int(dur_s[..], 10);
    let eff_dur = if ok_d && dur > 0 { dur } else { 3600 };

    var creds = enterprise_service::StsCredentials { .. };
    let err = enterprise_service::cmd_assume_role_web_identity_ex(
        db, token[..], ectx.oidc_secret[..], ectx.oidc_jwk_cfg[..], eff_dur, kboot_ddd::now_sec(), creds
    );
    if kboot_ddd::is_err(err) {
        var xml: u8[>..] = [];
        s3_xml::format_error_xml("InvalidIdentityToken", err.message[..], "/", req_id, xml);
        resp.status = 403;
        resp.content_type = "application/xml";
        resp.handled = true;
        resp.body.clear(); resp.body.append(xml[..]);
        return true;
    }

    var exp_iso: u8[>..] = [];
    crypto_hash::format_iso8601(creds.expires_at_sec, exp_iso);
    var xml: u8[>..] = [];
    xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.append("<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">");
    xml.append("<AssumeRoleWithWebIdentityResult><Credentials>");
    format(xml, "<AccessKeyId>", creds.access_key[..], "</AccessKeyId>");
    format(xml, "<SecretAccessKey>", creds.secret_key[..], "</SecretAccessKey>");
    format(xml, "<SessionToken>", creds.session_token[..], "</SessionToken>");
    format(xml, "<Expiration>", exp_iso[..], "</Expiration>");
    xml.append("</Credentials><SubjectFromWebIdentityToken>");
    s3_xml::xml_escape(creds.subject[..], xml);
    xml.append("</SubjectFromWebIdentityToken></AssumeRoleWithWebIdentityResult>");
    format(xml, "<ResponseMetadata><RequestId>", req_id, "</RequestId></ResponseMetadata>");
    xml.append("</AssumeRoleWithWebIdentityResponse>");
    resp.status = 200;
    resp.content_type = "application/xml";
    resp.handled = true;
    resp.body.clear(); resp.body.append(xml[..]);
    return true;
}

// ---------------------------------------------------------------------------
// 3. S3 Select (`POST /{bucket}/{key}?select` / `?select-type=2`)
// ---------------------------------------------------------------------------

fn handle_s3_select(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                    req: const kboot_http::Request&, resp: kboot_http::Response&,
                    bucket: const u8[:], key: const u8[:], req_id: const u8[:]) -> bool {
    var d1: u8[>..] = [];
    var d2: u8[>..] = [];
    if req.method[..] != "POST" || (!kboot_http::req_query(req, "select", d1) && !kboot_http::req_query(req, "select-type", d2)) {
        return false;
    }
    var sql: u8[>..] = [];
    var is_json_in = false;
    var has_csv_hdr = false;
    var out_json = false;

    if s3_xml::xml_tag_value(req.body[..], "Expression", sql) {
        if find(req.body[..], "<JSON>") >= 0 { is_json_in = true; }
        var fh: u8[>..] = [];
        if s3_xml::xml_tag_value(req.body[..], "FileHeaderInfo", fh) && fh[..] == "USE" {
            has_csv_hdr = true;
        }
        if find(req.body[..], "<OutputSerialization><JSON") >= 0 { out_json = true; }
    } else {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len == 0 && doc {
            let ex, ok = json::as_string(json::member(doc, "expression"));
            if ok { sql.append(ex); }
            let fmt, _ = json::as_string(json::member(doc, "input_format"));
            if fmt == "json" { is_json_in = true; }
            let hdr, _ = json::as_bool(json::member(doc, "csv_header"));
            has_csv_hdr = hdr;
            let ofmt, _ = json::as_string(json::member(doc, "output_format"));
            if ofmt == "json" { out_json = true; }
        }
    }

    var records: u8[>..] = [];
    var scanned: i64 = 0;
    var matched: i64 = 0;
    let err = enterprise_service::qry_s3_select(
        db, ectx.pool, ectx.crypto, bucket, key, sql[..],
        is_json_in, has_csv_hdr, out_json, records, scanned, matched
    );
    if kboot_ddd::is_err(err) {
        var xml: u8[>..] = [];
        let st = s3_xml::map_domain_err_to_s3(err, req.path[..], req_id, xml);
        resp.status = st; resp.content_type = "application/xml"; resp.handled = true;
        resp.body.clear(); resp.body.append(xml[..]);
        return true;
    }

    var fmt_q: u8[>..] = [];
    if kboot_http::req_query(req, "format", fmt_q) && fmt_q[..] == "plain" {
        kboot_http::resp_bytes(resp, 200, "text/plain", records[..]);
        return true;
    }

    // Authentic AWS EventStream binary response (Records + Stats + End)
    var stream: u8[>..] = [];
    if records.len > 0 {
        append_eventstream_msg(stream, "Records", "application/octet-stream", records[..]);
    }
    var stats_xml: u8[>..] = [];
    format(stats_xml, "<Stats><BytesScanned>", scanned, "</BytesScanned><BytesProcessed>",
           scanned, "</BytesProcessed><BytesReturned>", records.len, "</BytesReturned></Stats>");
    append_eventstream_msg(stream, "Stats", "text/xml", stats_xml[..]);
    append_eventstream_msg(stream, "End", "", "");
    kboot_http::resp_set_header(resp, "x-amz-request-id", req_id);
    kboot_http::resp_bytes(resp, 200, "application/vnd.amazon.eventstream", stream[..]);
    return true;
}

// ---------------------------------------------------------------------------
// 4. Bucket Notification (`?notification`) & Bucket Replication (`?replication`)
// ---------------------------------------------------------------------------

fn handle_bucket_enterprise_sub(db: const kboot_orm::Db&, req: const kboot_http::Request&,
                                resp: kboot_http::Response&, bucket: const u8[:],
                                req_id: const u8[:]) -> bool {
    var dummy: u8[>..] = [];
    if kboot_http::req_query(req, "notification", dummy) {
        let ua = kboot_http::req_header(req, "User-Agent");
        let want_xml = find(ua, "Boto") >= 0 || find(ua, "aws-cli") >= 0 || find(kboot_http::req_header(req, "Accept"), "xml") >= 0;
        if req.method[..] == "GET" {
            if want_xml {
                resp.status = 200; resp.content_type = "application/xml"; resp.handled = true;
                resp.body.clear();
                resp.body.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>");
                return true;
            }
            var j: u8[>..] = [];
            let _ = enterprise_service::qry_get_notifications_json(db, bucket, j);
            kboot_http::resp_json(resp, 200, j[..]);
            return true;
        }
        if req.method[..] == "PUT" {
            let btrim = trim(req.body[..]);
            if starts_with(btrim, "<") {
                var rid: u8[>..] = []; let _ = s3_xml::xml_tag_value(btrim, "Id", rid);
                var ev: u8[>..] = []; let _ = s3_xml::xml_tag_value(btrim, "Event", ev);
                var url: u8[>..] = [];
                if !s3_xml::xml_tag_value(btrim, "Queue", url) {
                    let _ = s3_xml::xml_tag_value(btrim, "Topic", url);
                }
                if url.len > 0 {
                    let rule = enterprise_ctx::NotificationRule {
                        id: kboot_ddd::clip(if rid.len > 0 { rid[..] } else { "xml-rule" }, 127),
                        event_pattern: kboot_ddd::clip(if ev.len > 0 { ev[..] } else { "s3:ObjectCreated:*" }, 63),
                        prefix: "",
                        suffix: "",
                        webhook_url: kboot_ddd::clip(url[..], 511),
                    };
                    let _ = enterprise_service::cmd_put_notification_rule(db, bucket, rule);
                }
                kboot_http::resp_empty(resp, 200);
                return true;
            }
            var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
            let doc, jerr = json::parse(req.body[..], nodes, jbuf);
            if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
            let rid, _ = json::as_string(json::member(doc, "id"));
            let ep, _ = json::as_string(json::member(doc, "event_pattern"));
            let pfx, _ = json::as_string(json::member(doc, "prefix"));
            let sfx, _ = json::as_string(json::member(doc, "suffix"));
            let url, _ = json::as_string(json::member(doc, "webhook_url"));
            let rule = enterprise_ctx::NotificationRule {
                id: kboot_ddd::clip(if rid.len > 0 { rid } else { "default" }, 127),
                event_pattern: kboot_ddd::clip(if ep.len > 0 { ep } else { "s3:ObjectCreated:*" }, 63),
                prefix: kboot_ddd::clip(pfx, 255),
                suffix: kboot_ddd::clip(sfx, 127),
                webhook_url: kboot_ddd::clip(url, 511),
            };
            let err = enterprise_service::cmd_put_notification_rule(db, bucket, rule);
            if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"bad_notification\"}"); return true; }
            kboot_http::resp_empty(resp, 200);
            return true;
        }
    }

    if kboot_http::req_query(req, "replication", dummy) {
        if req.method[..] == "GET" {
            var j: u8[>..] = [];
            let _ = enterprise_service::qry_get_replication_json(db, bucket, j);
            kboot_http::resp_json(resp, 200, j[..]);
            return true;
        }
        if req.method[..] == "PUT" {
            var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
            let doc, jerr = json::parse(req.body[..], nodes, jbuf);
            if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
            let rid, _ = json::as_string(json::member(doc, "id"));
            let pfx, _ = json::as_string(json::member(doc, "prefix"));
            let ep, _ = json::as_string(json::member(doc, "target_endpoint"));
            let tb, _ = json::as_string(json::member(doc, "target_bucket"));
            let ak, _ = json::as_string(json::member(doc, "target_ak"));
            let sk, _ = json::as_string(json::member(doc, "target_sk"));
            let rg, _ = json::as_string(json::member(doc, "target_region"));
            let err = enterprise_service::cmd_put_replication_rule(
                db, bucket, if rid.len > 0 { rid } else { "rep-1" }, pfx, ep, tb, ak, sk, rg
            );
            if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"bad_replication\"}"); return true; }
            kboot_http::resp_empty(resp, 200);
            return true;
        }
        if req.method[..] == "DELETE" {
            let _ = enterprise_service::cmd_delete_replication_rules(db, bucket);
            kboot_http::resp_empty(resp, 204);
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 5. WebDAV Gateway (`/dav`, `/dav/{bucket}`, `/dav/{bucket}/{key...}`)
// ---------------------------------------------------------------------------

// Shared IAM + Bucket-Policy authorization guard for WebDAV, Swift, Iceberg, and S3 Vectors
fn authorize_proto(db: const kboot_orm::Db&, principal: const iam_ctx::AuthPrincipal&,
                   action: const u8[:], bucket: const u8[:], key: const u8[:]) -> bool {
    var bpol: u8[>..] = [];
    var pab = bucket_ctx::PublicAccessBlock { .. };
    if bucket.len > 0 {
        var b = bucket_ctx::BucketAggregate { .. };
        let found, qerr = bucket_service::qry_get_bucket(db, bucket, b);
        if !kboot_ddd::is_err(qerr) && found {
            bpol.append(b.policy_json[..]);
            pab = b.pab;
        }
    }
    return iam_ctx::authorize_s3(principal, action, bucket, key, bpol[..], pab);
}

fn check_basic_auth(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                    req: const kboot_http::Request&, principal: const iam_ctx::AuthPrincipal&,
                    out_p: iam_ctx::AuthPrincipal&) -> bool {
    out_p = iam_ctx::AuthPrincipal { .. };
    if principal.authenticated {
        out_p = principal;
        return true;
    }
    let ah = trim(kboot_http::req_header(req, "Authorization"));
    if !starts_with(ah, "Basic ") { return false; }
    var dec: u8[>..] = [];
    if !base64::decode(dec, trim(ah[6..])) { return false; }
    let col = find(dec[..], ":");
    if col <= 0 { return false; }
    let ak = dec[..col];
    let sk = dec[col + 1..];
    if ak == ectx.root_access_key[..] && kboot_auth::ct_eq(sk, ectx.root_secret_key[..]) {
        out_p = iam_ctx::AuthPrincipal {
            authenticated: true,
            is_root: true,
            access_key: kboot_ddd::clip(ak, 63),
            role: "admin",
            ..
        };
        return true;
    }
    var u = iam_ctx::IamUserAggregate { .. };
    let found, qerr = admin_service::qry_get_iam_user(db, ak, u);
    if !kboot_ddd::is_err(qerr) && found && u.enabled && kboot_auth::ct_eq(sk, u.secret_key[..]) {
        out_p = iam_ctx::AuthPrincipal {
            authenticated: true,
            is_root: false,
            access_key: u.access_key,
            role: u.role,
            policy_json: u.policy_json,
        };
        return true;
    }
    return false;
}

fn handle_webdav(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                 req: const kboot_http::Request&, resp: kboot_http::Response&,
                 principal: const iam_ctx::AuthPrincipal&) -> bool {
    let path = req.path[..];
    if path != "/dav" && !starts_with(path, "/dav/") { return false; }

    let m = req.method[..];
    if m == "OPTIONS" {
        kboot_http::resp_set_header(resp, "DAV", "1, 2");
        kboot_http::resp_set_header(resp, "Allow", "OPTIONS, PROPFIND, MKCOL, GET, HEAD, PUT, DELETE, COPY, MOVE");
        kboot_http::resp_empty(resp, 200);
        return true;
    }

    var dav_p = iam_ctx::AuthPrincipal { .. };
    if !check_basic_auth(ectx, db, req, principal, dav_p) {
        kboot_http::resp_set_header(resp, "WWW-Authenticate", "Basic realm=\"KFS WebDAV\"");
        kboot_http::resp_empty(resp, 401);
        return true;
    }
    let actor = dav_p.access_key[..];
    let corr = kboot_ddd::correlation_new("webdav", actor, path);

    let sub = if path.len <= 5 { "" } else { path[5..] };
    let sl = find(sub, "/");
    let bucket = if sl < 0 { sub } else { sub[..sl] };
    let key = if sl < 0 { "" } else { sub[sl + 1..] };

    if m == "PROPFIND" {
        let act: const u8[:] = if bucket.len == 0 { "s3:ListAllMyBuckets" } else { "s3:ListBucket" };
        if !authorize_proto(db, dav_p, act, bucket, "") { kboot_http::resp_empty(resp, 403); return true; }
        var xml: u8[>..] = [];
        xml.append("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
        if bucket.len == 0 {
            var bkts: bucket_ctx::BucketAggregate[>..] = [];
            let _ = bucket_service::qry_list_buckets(db, bkts);
            for i in bkts.len {
                format(xml, "<D:response><D:href>/dav/", bkts[i].name[..],
                       "/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
            }
        } else {
            var lres = object_service::ListObjectsResult { .. };
            let _ = object_service::qry_list_objects(db, bucket, key, "", "", 1000, lres);
            for i in lres.objects.len {
                let o = lres.objects[i];
                xml.append("<D:response><D:href>/dav/");
                xml.append(bucket); xml.push('/');
                s3_xml::xml_escape(o.key[..], xml);
                format(xml, "</D:href><D:propstat><D:prop><D:getcontentlength>", o.size_bytes,
                       "</D:getcontentlength><D:getetag>\"", o.etag[..],
                       "\"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
            }
        }
        xml.append("</D:multistatus>");
        resp.status = 207; resp.content_type = "application/xml"; resp.handled = true;
        resp.body.clear(); resp.body.append(xml[..]);
        return true;
    }

    if m == "MKCOL" {
        if bucket.len == 0 { kboot_http::resp_empty(resp, 400); return true; }
        if key.len == 0 {
            if !authorize_proto(db, dav_p, "s3:CreateBucket", bucket, "") { kboot_http::resp_empty(resp, 403); return true; }
            var b = bucket_ctx::BucketAggregate { .. };
            let err = bucket_service::cmd_create_bucket(db, bucket, ectx.region[..], actor, false, corr, b);
            kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 405 } else { 201 });
            return true;
        }
        if !authorize_proto(db, dav_p, "s3:PutObject", bucket, key) { kboot_http::resp_empty(resp, 403); return true; }
        var dkey: u8[>..] = [];
        dkey.append(key);
        if !ends_with(dkey[..], "/") { dkey.push('/'); }
        var opts = object_service::PutObjectOpts { content_type: "application/x-directory", .. };
        var obj = object_ctx::ObjectAggregate { .. };
        let err = object_service::cmd_put_object(db, ectx.pool, ectx.crypto, bucket, dkey[..], "", opts, corr, obj);
        kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 409 } else { 201 });
        return true;
    }

    if bucket.len == 0 || key.len == 0 {
        kboot_http::resp_empty(resp, 400);
        return true;
    }

    if m == "PUT" {
        if !authorize_proto(db, dav_p, "s3:PutObject", bucket, key) { kboot_http::resp_empty(resp, 403); return true; }
        let ct = kboot_http::req_header(req, "Content-Type");
        var opts = object_service::PutObjectOpts {
            content_type: kboot_ddd::clip(if ct.len > 0 { ct } else { "application/octet-stream" }, 127),
            ..
        };
        var obj = object_ctx::ObjectAggregate { .. };
        let err = object_service::cmd_put_object(db, ectx.pool, ectx.crypto, bucket, key, req.body[..], opts, corr, obj);
        kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 400 } else { 201 });
        return true;
    }
    if m == "GET" || m == "HEAD" {
        if !authorize_proto(db, dav_p, "s3:GetObject", bucket, key) { kboot_http::resp_empty(resp, 403); return true; }
        var obj = object_ctx::ObjectAggregate { .. };
        var pl: u8[>..] = [];
        var rmet = shard_store::ReadMetrics { .. };
        let err = object_service::qry_get_object(db, ectx.pool, ectx.crypto, bucket, key, "", "", "", obj, pl, rmet);
        if kboot_ddd::is_err(err) { kboot_http::resp_empty(resp, 404); return true; }
        var qe: u8[>..] = []; format(qe, "\"", obj.etag[..], "\"");
        kboot_http::resp_set_header(resp, "ETag", qe[..]);
        kboot_http::resp_bytes(resp, 200, obj.content_type[..], pl[..]);
        return true;
    }
    if m == "DELETE" {
        if !authorize_proto(db, dav_p, "s3:DeleteObject", bucket, key) { kboot_http::resp_empty(resp, 403); return true; }
        var dres = object_service::DeleteObjectResult { .. };
        let err = object_service::cmd_delete_object(db, ectx.pool, bucket, key, "", false, false, corr, dres);
        kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 404 } else { 204 });
        return true;
    }
    if m == "COPY" || m == "MOVE" {
        let dest_raw = trim(kboot_http::req_header(req, "Destination"));
        let di = find(dest_raw, "/dav/");
        if di < 0 { kboot_http::resp_empty(resp, 400); return true; }
        let dsub = dest_raw[di + 5..];
        let dsl = find(dsub, "/");
        if dsl <= 0 { kboot_http::resp_empty(resp, 400); return true; }
        let dbkt = dsub[..dsl];
        let dkey = dsub[dsl + 1..];
        if !authorize_proto(db, dav_p, "s3:GetObject", bucket, key) ||
           !authorize_proto(db, dav_p, "s3:PutObject", dbkt, dkey) ||
           (m == "MOVE" && !authorize_proto(db, dav_p, "s3:DeleteObject", bucket, key)) {
            kboot_http::resp_empty(resp, 403);
            return true;
        }
        // Prevent self-MOVE from deleting the source object!
        if m == "MOVE" && dbkt == bucket && dkey == key {
            kboot_http::resp_empty(resp, 204);
            return true;
        }
        var opts = object_service::PutObjectOpts { .. };
        var obj = object_ctx::ObjectAggregate { .. };
        var no_tags: bucket_service::TagKV[>..] = [];
        let cerr = object_service::cmd_copy_object(db, ectx.pool, ectx.crypto, bucket, key, "", dbkt, dkey, false, false, opts, "", "", no_tags[..], corr, obj);
        if kboot_ddd::is_err(cerr) { kboot_http::resp_empty(resp, 404); return true; }
        if m == "MOVE" {
            var dres = object_service::DeleteObjectResult { .. };
            let _ = object_service::cmd_delete_object(db, ectx.pool, bucket, key, "", false, false, corr, dres);
        }
        kboot_http::resp_empty(resp, 201);
        return true;
    }
    kboot_http::resp_empty(resp, 405);
    return true;
}

// ---------------------------------------------------------------------------
// 6. OpenStack Keystone v3 (`/v3/auth/tokens`) & Swift API (`/swift/v1/*`)
// ---------------------------------------------------------------------------

fn handle_keystone_and_swift(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                             req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    let path = req.path[..];
    if req.method[..] == "POST" && path == "/v3/auth/tokens" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let auth = json::member(doc, "auth");
        let ident = json::member(auth, "identity");
        let pwd = json::member(ident, "password");
        let usr = json::member(pwd, "user");
        let uname, ok1 = json::as_string(json::member(usr, "name"));
        let upass, ok2 = json::as_string(json::member(usr, "password"));
        if !ok1 || !ok2 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_user_credentials\"}"); return true; }
        let un_c = kboot_ddd::clip(uname, 63);
        let up_c = kboot_ddd::clip(upass, 127);
        var tok: u8[>..] = [];
        let err = enterprise_service::cmd_keystone_issue_token(
            db, un_c[..], up_c[..], "default", ectx.root_access_key[..], ectx.root_secret_key[..],
            kboot_ddd::now_sec(), tok
        );
        if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 401, "{\"error\":\"unauthorized\"}"); return true; }
        kboot_http::resp_set_header(resp, "X-Subject-Token", tok[..]);
        var j: u8[>..] = [];
        j.append("{\"token\":{\"user\":{\"name\":"); json::format_string(j, un_c[..]);
        j.append("},\"catalog\":[{\"type\":\"object-store\",\"name\":\"swift\",\"endpoints\":[{\"interface\":\"public\",\"url\":\"/swift/v1/AUTH_default\"}]}]}}");
        kboot_http::resp_json(resp, 201, j[..]);
        return true;
    }

    if !starts_with(path, "/swift/v1/") { return false; }
    let xtok = trim(kboot_http::req_header(req, "X-Auth-Token"));
    var ak: u8[>..] = [];
    var rl: u8[>..] = [];
    if !enterprise_service::qry_keystone_validate_token(db, xtok, kboot_ddd::now_sec(), ak, rl) {
        kboot_http::resp_empty(resp, 401);
        return true;
    }
    // Reconstruct full IAM AuthPrincipal and verify non-root IAM user is still active/enabled!
    var sw_p = iam_ctx::AuthPrincipal { .. };
    if ak[..] == ectx.root_access_key[..] {
        sw_p = iam_ctx::AuthPrincipal {
            authenticated: true, is_root: true,
            access_key: kboot_ddd::clip(ak[..], 63), role: "admin", ..
        };
    } else {
        var u = iam_ctx::IamUserAggregate { .. };
        let found, qerr = admin_service::qry_get_iam_user(db, ak[..], u);
        if kboot_ddd::is_err(qerr) || !found || !u.enabled {
            kboot_http::resp_empty(resp, 401);
            return true;
        }
        sw_p = iam_ctx::AuthPrincipal {
            authenticated: true, is_root: false,
            access_key: u.access_key, role: u.role, policy_json: u.policy_json,
        };
    }
    let corr = kboot_ddd::correlation_new("swift", ak[..], path);
    let rest = path[10..];
    let s1 = find(rest, "/");
    let m = req.method[..];

    // Account level: /swift/v1/{account}
    if s1 < 0 || s1 + 1 == rest.len {
        if m == "GET" {
            if !authorize_proto(db, sw_p, "s3:ListAllMyBuckets", "", "") { kboot_http::resp_empty(resp, 403); return true; }
            var bkts: bucket_ctx::BucketAggregate[>..] = [];
            let _ = bucket_service::qry_list_buckets(db, bkts);
            var out: u8[>..] = [];
            for i in bkts.len { out.append(bkts[i].name[..]); out.push('\n'); }
            kboot_http::resp_bytes(resp, 200, "text/plain", out[..]);
            return true;
        }
        kboot_http::resp_empty(resp, 204);
        return true;
    }
    let after_acct = rest[s1 + 1..];
    let s2 = find(after_acct, "/");
    let container = if s2 < 0 { after_acct } else { after_acct[..s2] };
    let obj_key = if s2 < 0 { "" } else { after_acct[s2 + 1..] };

    // Container level: /swift/v1/{account}/{container}
    if obj_key.len == 0 {
        if m == "PUT" {
            if !authorize_proto(db, sw_p, "s3:CreateBucket", container, "") { kboot_http::resp_empty(resp, 403); return true; }
            var b = bucket_ctx::BucketAggregate { .. };
            let err = bucket_service::cmd_create_bucket(db, container, ectx.region[..], ak[..], false, corr, b);
            kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 202 } else { 201 });
            return true;
        }
        if m == "GET" {
            if !authorize_proto(db, sw_p, "s3:ListBucket", container, "") { kboot_http::resp_empty(resp, 403); return true; }
            var lres = object_service::ListObjectsResult { .. };
            let err = object_service::qry_list_objects(db, container, "", "", "", 1000, lres);
            if kboot_ddd::is_err(err) { kboot_http::resp_empty(resp, 404); return true; }
            var out: u8[>..] = [];
            for i in lres.objects.len { out.append(lres.objects[i].key[..]); out.push('\n'); }
            kboot_http::resp_bytes(resp, 200, "text/plain", out[..]);
            return true;
        }
        if m == "DELETE" {
            if !authorize_proto(db, sw_p, "s3:DeleteBucket", container, "") { kboot_http::resp_empty(resp, 403); return true; }
            let err = bucket_service::cmd_delete_bucket(db, container, corr);
            kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 409 } else { 204 });
            return true;
        }
        kboot_http::resp_empty(resp, 405);
        return true;
    }

    // Object level: /swift/v1/{account}/{container}/{object}
    if m == "PUT" {
        if !authorize_proto(db, sw_p, "s3:PutObject", container, obj_key) { kboot_http::resp_empty(resp, 403); return true; }
        let ct = kboot_http::req_header(req, "Content-Type");
        var opts = object_service::PutObjectOpts {
            content_type: kboot_ddd::clip(if ct.len > 0 { ct } else { "application/octet-stream" }, 127),
            ..
        };
        var obj = object_ctx::ObjectAggregate { .. };
        let err = object_service::cmd_put_object(db, ectx.pool, ectx.crypto, container, obj_key, req.body[..], opts, corr, obj);
        if kboot_ddd::is_err(err) { kboot_http::resp_empty(resp, 400); return true; }
        kboot_http::resp_set_header(resp, "ETag", obj.etag[..]);
        kboot_http::resp_empty(resp, 201);
        return true;
    }
    if m == "GET" || m == "HEAD" {
        if !authorize_proto(db, sw_p, "s3:GetObject", container, obj_key) { kboot_http::resp_empty(resp, 403); return true; }
        var obj = object_ctx::ObjectAggregate { .. };
        var pl: u8[>..] = [];
        var rmet = shard_store::ReadMetrics { .. };
        let err = object_service::qry_get_object(db, ectx.pool, ectx.crypto, container, obj_key, "", "", "", obj, pl, rmet);
        if kboot_ddd::is_err(err) { kboot_http::resp_empty(resp, 404); return true; }
        kboot_http::resp_set_header(resp, "ETag", obj.etag[..]);
        kboot_http::resp_bytes(resp, 200, obj.content_type[..], pl[..]);
        return true;
    }
    if m == "DELETE" {
        if !authorize_proto(db, sw_p, "s3:DeleteObject", container, obj_key) { kboot_http::resp_empty(resp, 403); return true; }
        var dres = object_service::DeleteObjectResult { .. };
        let err = object_service::cmd_delete_object(db, ectx.pool, container, obj_key, "", false, false, corr, dres);
        kboot_http::resp_empty(resp, if kboot_ddd::is_err(err) { 404 } else { 204 });
        return true;
    }
    kboot_http::resp_empty(resp, 405);
    return true;
}

// ---------------------------------------------------------------------------
// 7. S3 Tables — Apache Iceberg REST Catalog (`/iceberg/v1/*`)
// ---------------------------------------------------------------------------

fn handle_iceberg(db: const kboot_orm::Db&, req: const kboot_http::Request&,
                  resp: kboot_http::Response&, principal: const iam_ctx::AuthPrincipal&) -> bool {
    let path = req.path[..];
    if !starts_with(path, "/iceberg/v1/") { return false; }
    let m = req.method[..];
    let ice_act: const u8[:] = if m == "GET" { "s3:GetObject" }
        else if m == "DELETE" { "s3:DeleteObject" }
        else { "s3:PutObject" };
    if !principal.authenticated || !authorize_proto(db, principal, ice_act, "iceberg", path) {
        kboot_http::resp_json(resp, 403, "{\"error\":{\"message\":\"Access denied\",\"type\":\"ForbiddenException\",\"code\":403}}");
        return true;
    }
    if m == "GET" && path == "/iceberg/v1/config" {
        kboot_http::resp_json(resp, 200, "{\"defaults\":{\"warehouse\":\"s3://iceberg-warehouse\"},\"overrides\":{}}");
        return true;
    }
    if path == "/iceberg/v1/namespaces" {
        if m == "GET" {
            var j: u8[>..] = [];
            let _ = enterprise_service::qry_iceberg_list_ns_json(db, j);
            kboot_http::resp_json(resp, 200, j[..]);
            return true;
        }
        if m == "POST" {
            var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
            let doc, jerr = json::parse(req.body[..], nodes, jbuf);
            if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
            var ns_name: u8[>..] = [];
            let ns_arr = json::member(doc, "namespace");
            if ns_arr && ns_arr.first {
                let s, ok = json::as_string(ns_arr.first);
                if ok { ns_name.append(s); }
            }
            if ns_name.len == 0 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_namespace\"}"); return true; }
            let err = enterprise_service::cmd_iceberg_create_ns(db, ns_name[..], "{}");
            if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 409, "{\"error\":\"namespace_exists\"}"); return true; }
            var j: u8[>..] = [];
            j.append("{\"namespace\":["); json::format_string(j, ns_name[..]); j.append("],\"properties\":{}}");
            kboot_http::resp_json(resp, 200, j[..]);
            return true;
        }
    }
    if starts_with(path, "/iceberg/v1/namespaces/") {
        let rest = path[23..];
        let ti = find(rest, "/tables");
        if ti > 0 {
            let ns = rest[..ti];
            let tail = rest[ti + 7..];
            if tail.len == 0 {
                if m == "GET" {
                    var j: u8[>..] = [];
                    let _ = enterprise_service::qry_iceberg_list_tables_json(db, ns, j);
                    kboot_http::resp_json(resp, 200, j[..]);
                    return true;
                }
                if m == "POST" {
                    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
                    let doc, jerr = json::parse(req.body[..], nodes, jbuf);
                    if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
                    let tname, ok = json::as_string(json::member(doc, "name"));
                    if !ok || tname.len == 0 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_table_name\"}"); return true; }
                    let tn_c = kboot_ddd::clip(tname, 127);
                    var out: u8[>..] = [];
                    let err = enterprise_service::cmd_iceberg_create_table(db, ns, tn_c[..], "", out);
                    if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 409, "{\"error\":\"table_exists\"}"); return true; }
                    kboot_http::resp_json(resp, 200, out[..]);
                    return true;
                }
            } else if starts_with(tail, "/") && tail.len > 1 {
                let tname = tail[1..];
                if m == "GET" {
                    var out: u8[>..] = [];
                    let err = enterprise_service::qry_iceberg_load_table_json(db, ns, tname, out);
                    if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 404, "{\"error\":\"no_such_table\"}"); return true; }
                    kboot_http::resp_json(resp, 200, out[..]);
                    return true;
                }
                if m == "POST" {
                    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
                    let doc, jerr = json::parse(req.body[..], nodes, jbuf);
                    var snap_id: i64 = 0;
                    var mpath: u8[>..] = [];
                    if jerr.len == 0 && doc {
                        let s, oks = json::as_i64(json::member(doc, "snapshot_id"));
                        if oks { snap_id = s; }
                        let mp, okm = json::as_string(json::member(doc, "manifest_list"));
                        if okm { mpath.append(mp); }
                    }
                    var out: u8[>..] = [];
                    let err = enterprise_service::cmd_iceberg_commit_table(db, ns, tname, snap_id, mpath[..], out);
                    if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 409, "{\"error\":\"commit_failed\"}"); return true; }
                    kboot_http::resp_json(resp, 200, out[..]);
                    return true;
                }
                if m == "DELETE" {
                    let _ = enterprise_service::cmd_iceberg_drop_table(db, ns, tname);
                    kboot_http::resp_empty(resp, 204);
                    return true;
                }
            }
        }
    }
    kboot_http::resp_json(resp, 404, "{\"error\":\"iceberg_route_not_found\"}");
    return true;
}

// ---------------------------------------------------------------------------
// 8. S3 Vectors API (`/vectors/v1/*`)
// ---------------------------------------------------------------------------

fn handle_vectors(db: const kboot_orm::Db&, req: const kboot_http::Request&,
                  resp: kboot_http::Response&, principal: const iam_ctx::AuthPrincipal&) -> bool {
    let path = req.path[..];
    if !starts_with(path, "/vectors/v1/") { return false; }
    let vec_act: const u8[:] = if path == "/vectors/v1/ListVectorBuckets" { "s3:ListAllMyBuckets" }
        else if path == "/vectors/v1/QueryVectors" { "s3:GetObject" }
        else if path == "/vectors/v1/DeleteVectors" { "s3:DeleteObject" }
        else if path == "/vectors/v1/CreateVectorBucket" { "s3:CreateBucket" }
        else { "s3:PutObject" };
    if !principal.authenticated || !authorize_proto(db, principal, vec_act, "vectors", path) {
        kboot_http::resp_json(resp, 403, "{\"error\":\"AccessDenied\"}");
        return true;
    }
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(req.body[..], nodes, jbuf);

    if path == "/vectors/v1/ListVectorBuckets" {
        var j: u8[>..] = [];
        let _ = enterprise_service::qry_list_vector_buckets_json(db, j);
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }
    if jerr.len > 0 || !doc {
        kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}");
        return true;
    }
    if path == "/vectors/v1/CreateVectorBucket" {
        let nm, ok = json::as_string(json::member(doc, "vectorBucketName"));
        if !ok { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_name\"}"); return true; }
        let err = enterprise_service::cmd_create_vector_bucket(db, nm);
        if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"create_failed\"}"); return true; }
        kboot_http::resp_json(resp, 200, "{\"status\":\"created\"}");
        return true;
    }
    if path == "/vectors/v1/CreateIndex" {
        let b, ok1 = json::as_string(json::member(doc, "vectorBucketName"));
        let idx, ok2 = json::as_string(json::member(doc, "indexName"));
        let dim, ok3 = json::as_i64(json::member(doc, "dimension"));
        let met, _ = json::as_string(json::member(doc, "distanceMetric"));
        if !(ok1 && ok2 && ok3) { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_index_fields\"}"); return true; }
        let err = enterprise_service::cmd_create_vector_index(db, b, idx, dim, met);
        if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"create_index_failed\"}"); return true; }
        kboot_http::resp_json(resp, 200, "{\"status\":\"created\"}");
        return true;
    }
    if path == "/vectors/v1/PutVectors" {
        let b, ok1 = json::as_string(json::member(doc, "vectorBucketName"));
        let idx, ok2 = json::as_string(json::member(doc, "indexName"));
        let vk, ok3 = json::as_string(json::member(doc, "key"));
        let vc, ok4 = json::as_string(json::member(doc, "vector_csv"));
        let mj, _ = json::as_string(json::member(doc, "metadata_json"));
        if !(ok1 && ok2 && ok3 && ok4) { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_vector_fields\"}"); return true; }
        let err = enterprise_service::cmd_put_vector(db, b, idx, vk, vc, mj);
        if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"put_vector_failed\"}"); return true; }
        kboot_http::resp_json(resp, 200, "{\"status\":\"stored\"}");
        return true;
    }
    if path == "/vectors/v1/DeleteVectors" {
        let b, _ = json::as_string(json::member(doc, "vectorBucketName"));
        let idx, _ = json::as_string(json::member(doc, "indexName"));
        let vk, _ = json::as_string(json::member(doc, "key"));
        let _ = enterprise_service::cmd_delete_vector(db, b, idx, vk);
        kboot_http::resp_json(resp, 200, "{\"status\":\"deleted\"}");
        return true;
    }
    if path == "/vectors/v1/QueryVectors" {
        let b, ok1 = json::as_string(json::member(doc, "vectorBucketName"));
        let idx, ok2 = json::as_string(json::member(doc, "indexName"));
        let qv, ok3 = json::as_string(json::member(doc, "query_csv"));
        let tk, _ = json::as_i64(json::member(doc, "topK"));
        let fk, _ = json::as_string(json::member(doc, "filter_key"));
        let fv, _ = json::as_string(json::member(doc, "filter_val"));
        if !(ok1 && ok2 && ok3) { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_query_fields\"}"); return true; }
        var out: u8[>..] = [];
        let err = enterprise_service::qry_query_vectors_json(db, b, idx, qv, if tk > 0 { tk } else { 5 }, fk, fv, out);
        if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"query_failed\"}"); return true; }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    kboot_http::resp_json(resp, 404, "{\"error\":\"unknown_vector_action\"}");
    return true;
}

// ---------------------------------------------------------------------------
// 9. Enterprise Admin REST Extensions (`/kfs/admin/v1/pools*`, `/tiers*`, `/replication*`, `/events*`)
// ---------------------------------------------------------------------------

fn handle_admin_enterprise(ectx: const EnterpriseCtx&, db: const kboot_orm::Db&,
                           req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    let m = req.method[..];
    let path = req.path[..];

    if m == "GET" && path == "/kfs/admin/v1/pools" {
        enterprise_service::ensure_default_pool(db, ectx.pool);
        var j: u8[>..] = [];
        let _ = enterprise_service::qry_list_pools_json(db, j);
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/pools/expand" {
        enterprise_service::ensure_default_pool(db, ectx.pool);
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let pid, ok1 = json::as_string(json::member(doc, "pool_id"));
        let csv, ok2 = json::as_string(json::member(doc, "drives_csv"));
        let par, okp = json::as_i64(json::member(doc, "parity"));
        if !ok1 || !ok2 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_pool_fields\"}"); return true; }
        let err = enterprise_service::cmd_pool_expand(db, ectx.pool, pid, csv, if okp { par } else { -1 });
        if kboot_ddd::is_err(err) {
            var ej: u8[>..] = []; ej.append("{\"error\":"); json::format_string(ej, err.message[..]); ej.push('}');
            kboot_http::resp_json(resp, 400, ej[..]);
            return true;
        }
        kboot_http::resp_json(resp, 201, "{\"status\":\"expanded\"}");
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/pools/decommission" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let src, ok1 = json::as_string(json::member(doc, "src_pool_id"));
        let dst, ok2 = json::as_string(json::member(doc, "dst_pool_id"));
        if !ok1 || !ok2 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_pool_ids\"}"); return true; }
        var sum = enterprise_service::PoolDecommissionSummary { .. };
        let err = enterprise_service::cmd_pool_decommission(db, ectx.pool, src, dst, sum);
        if kboot_ddd::is_err(err) {
            var ej: u8[>..] = []; ej.append("{\"error\":"); json::format_string(ej, err.message[..]); ej.push('}');
            kboot_http::resp_json(resp, 400, ej[..]);
            return true;
        }
        var j: u8[>..] = [];
        format(j, "{\"objects_migrated\":", sum.objects_migrated,
               ",\"objects_failed\":", sum.objects_failed,
               ",\"retired\":", if sum.retired { "true" } else { "false" }, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/replication/sync" {
        var sum = enterprise_service::ReplicationSummary { .. };
        let _ = enterprise_service::cmd_sync_replication(db, ectx.pool, ectx.crypto, sum);
        var j: u8[>..] = [];
        format(j, "{\"objects_replicated\":", sum.objects_replicated,
               ",\"deletes_replicated\":", sum.deletes_replicated,
               ",\"failed\":", sum.failed, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/site-replication/sync" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let peer, ok = json::as_string(json::member(doc, "peer_endpoint"));
        if !ok || peer.len == 0 { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_peer_endpoint\"}"); return true; }
        var bundle: u8[>..] = [];
        let _ = enterprise_service::qry_export_site_bundle(db, bundle);
        let st = peer_rpc::site_sync_push(peer, ectx.cluster_secret[..], bundle[..]);
        if st != 200 { kboot_http::resp_json(resp, 502, "{\"error\":\"peer_sync_failed\"}"); return true; }
        kboot_http::resp_json(resp, 200, "{\"status\":\"synced\"}");
        return true;
    }
    if m == "GET" && path == "/kfs/admin/v1/tiers" {
        var j: u8[>..] = [];
        let _ = enterprise_service::qry_list_tiers_json(db, j);
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/tiers" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let tn, _ = json::as_string(json::member(doc, "tier_name"));
        let ep, _ = json::as_string(json::member(doc, "endpoint"));
        let rb, _ = json::as_string(json::member(doc, "remote_bucket"));
        let ak, _ = json::as_string(json::member(doc, "access_key"));
        let sk, _ = json::as_string(json::member(doc, "secret_key"));
        let rg, _ = json::as_string(json::member(doc, "region"));
        let err = enterprise_service::cmd_register_tier(db, tn, ep, rb, ak, sk, rg);
        if kboot_ddd::is_err(err) { kboot_http::resp_json(resp, 400, "{\"error\":\"tier_register_failed\"}"); return true; }
        kboot_http::resp_json(resp, 201, "{\"status\":\"registered\"}");
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/tiers/transition" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let b, _ = json::as_string(json::member(doc, "bucket"));
        let k, _ = json::as_string(json::member(doc, "key"));
        let tn, _ = json::as_string(json::member(doc, "tier_name"));
        let err = enterprise_service::cmd_transition_to_tier(db, ectx.pool, b, k, tn);
        if kboot_ddd::is_err(err) {
            var ej: u8[>..] = []; ej.append("{\"error\":"); json::format_string(ej, err.message[..]); ej.push('}');
            kboot_http::resp_json(resp, 400, ej[..]);
            return true;
        }
        kboot_http::resp_json(resp, 200, "{\"status\":\"transitioned\"}");
        return true;
    }
    if m == "GET" && path == "/kfs/admin/v1/events/log" {
        var j: u8[>..] = [];
        let _ = enterprise_service::qry_event_log_json(db, j);
        kboot_http::resp_json(resp, 200, j[..]);
        return true;
    }
    if m == "POST" && path == "/kfs/admin/v1/sts/revoke" {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(req.body[..], nodes, jbuf);
        if jerr.len > 0 || !doc { kboot_http::resp_json(resp, 400, "{\"error\":\"invalid_json\"}"); return true; }
        let ak, ok = json::as_string(json::member(doc, "access_key"));
        if !ok { kboot_http::resp_json(resp, 400, "{\"error\":\"missing_access_key\"}"); return true; }
        let _ = enterprise_service::cmd_revoke_sts_session(db, ak);
        kboot_http::resp_json(resp, 200, "{\"status\":\"revoked\"}");
        return true;
    }
    return false;
}
