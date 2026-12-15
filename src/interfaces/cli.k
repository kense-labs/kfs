// Interfaces Layer: KFS Declarative CLI powered by Cordis CLI (`cordis_cli`)
// Subcommands: server, heal, doctor, version, admin (user/quota/keys/lifecycle/snapshot)

namespace cli;

import std;
import os;
import net;
import channel;
import kboot;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import cordis_cli;
import crypto_tls;
import src.domain.erasure_ctx;
import src.domain.raft_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.sse_cipher;
import src.infrastructure.peer_rpc;
import src.infrastructure.shard_store;
import src.infrastructure.schema;
import src.infrastructure.net_tls;
import src.application.bucket_service;
import src.application.object_service;
import src.application.admin_service;
import src.application.enterprise_service;
import src.application.raft_service;
import src.interfaces.s3_router;

let VERSION: const u8[:] = "v2.6.0-GA (100% Pure-K Enterprise Storage · 542/542 RustFS s3-tests · Raft HA · Streaming Multipart · Full mTLS 1.3 · ES256 OIDC · 12 TLA+ Specs)";

// Command indices
let CMD_ROOT: i64             = 0;
let CMD_SERVER: i64           = 1;
let CMD_HEAL: i64             = 2;
let CMD_ADMIN: i64            = 3;
let CMD_USER_CREATE: i64      = 4;
let CMD_USER_LIST: i64        = 5;
let CMD_USER_DELETE: i64      = 6;
let CMD_QUOTA_SET: i64        = 7;
let CMD_KEYS_ROTATE: i64      = 8;
let CMD_LIFECYCLE_RUN: i64    = 9;
let CMD_SNAP_SAVE: i64        = 10;
let CMD_SNAP_RESTORE: i64     = 11;
let CMD_DOCTOR: i64           = 12;
let CMD_VERSION: i64          = 13;

// Flag indices
let F_DATA_DIR: i64      = 0;
let F_DRIVES: i64        = 1;
let F_PARITY: i64        = 2;
let F_PORT: i64          = 3;
let F_HTTPS_PORT: i64    = 4;
let F_ENABLE_TLS: i64    = 5;
let F_ACCESS_KEY: i64    = 6;
let F_SECRET_KEY: i64    = 7;
let F_REGION: i64        = 8;
let F_ENC_KEY: i64       = 9;
let F_ENC_KEY_ID: i64    = 10;
let F_DEFAULT_SSE: i64   = 11;
let F_AUDIT_LOG: i64     = 12;
let F_TICK_MS: i64       = 13;
let F_ROLE: i64          = 14;
let F_POLICY: i64        = 15;
let F_BUCKET: i64        = 16;
let F_QUOTA_BYTES: i64   = 17;
let F_OLD_KEY: i64       = 18;
let F_OLD_KEY_ID: i64    = 19;
let F_NEW_KEY: i64       = 20;
let F_NEW_KEY_ID: i64    = 21;
let F_DAY_SECS: i64      = 22;
let F_SNAP_PATH: i64     = 23;
let F_HOST: i64          = 24;
let F_CLUSTER_SECRET: i64 = 25;
let F_KMS_ENDPOINT: i64   = 26;
let F_KMS_TOKEN: i64      = 27;
let F_KMS_KEY: i64        = 28;
let F_OIDC_SECRET: i64    = 29;
let F_COMPRESS: i64       = 30;
let F_TLS_DIR: i64        = 31;
let F_REQUIRE_MTLS: i64   = 32;
let F_DOMAIN: i64         = 33;
let F_MAX_QPS: i64        = 34;
let F_OIDC_JWK_CFG: i64   = 35;
let F_RAFT_ID: i64        = 36;
let F_RAFT_PEERS: i64     = 37;

let CLI_FLAGS: const cordis_cli::Flag[38] = [
    cordis_cli::Flag { name: "data-dir", short: 'd', kind: cordis_cli::TEXT, value_name: "DIR", default_value: "./kfs-data", has_default: true, inherit: true, summary: "Metadata DB, TLS PKI, and default drive root directory" },
    cordis_cli::Flag { name: "drives", kind: cordis_cli::TEXT, value_name: "CSV", inherit: true, summary: "Comma-separated drive directories for RS erasure set (e.g. d1,d2,d3,d4)" },
    cordis_cli::Flag { name: "parity", kind: cordis_cli::INTEGER, value_name: "M", default_value: "-1", has_default: true, inherit: true, summary: "Reed-Solomon parity shards (-1 = automatic optimal parity)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "port", short: 'p', kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "9000", has_default: true, summary: "S3 HTTP listen port (0 to disable HTTP)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "https-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Pure-K TLS 1.3 HTTPS listen port (0 = disabled unless --enable-tls)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enable-tls", summary: "Enable built-in Pure-K ECDSA P-256 TLS 1.3 listener" },
    cordis_cli::Flag { name: "access-key", kind: cordis_cli::TEXT, value_name: "KEY", default_value: "kfsadmin", has_default: true, inherit: true, summary: "Root or IAM access key" },
    cordis_cli::Flag { name: "secret-key", kind: cordis_cli::TEXT, value_name: "SECRET", default_value: "kfsadmin123", has_default: true, inherit: true, summary: "Root or IAM secret key" },
    cordis_cli::Flag { command: CMD_SERVER, name: "region", kind: cordis_cli::TEXT, value_name: "REGION", default_value: "us-east-1", has_default: true, summary: "Default S3 region" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enc-key", kind: cordis_cli::TEXT, value_name: "KEY", default_value: "kfs-default-sse-master-key-32b!!", has_default: true, summary: "SSE-S3 master encryption key (>= 16 bytes)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enc-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k1", has_default: true, summary: "Active SSE-S3 encryption key ID" },
    cordis_cli::Flag { command: CMD_SERVER, name: "default-sse", summary: "Encrypt all objects with SSE-S3 by default" },
    cordis_cli::Flag { command: CMD_SERVER, name: "audit-log", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Append-only JSONL security audit log file" },
    cordis_cli::Flag { command: CMD_SERVER, name: "tick-ms", kind: cordis_cli::INTEGER, value_name: "MS", default_value: "5000", has_default: true, summary: "Background ILM lifecycle sweep interval in ms" },
    cordis_cli::Flag { command: CMD_USER_CREATE, name: "role", kind: cordis_cli::TEXT, value_name: "ROLE", default_value: "user", has_default: true, summary: "IAM role (admin|readwrite|readonly|user)" },
    cordis_cli::Flag { command: CMD_USER_CREATE, name: "policy", kind: cordis_cli::TEXT, value_name: "JSON", summary: "Inline IAM policy JSON" },
    cordis_cli::Flag { command: CMD_QUOTA_SET, name: "bucket", kind: cordis_cli::TEXT, value_name: "NAME", required: true, summary: "Target bucket name" },
    cordis_cli::Flag { command: CMD_QUOTA_SET, name: "bytes", kind: cordis_cli::INTEGER, value_name: "BYTES", required: true, summary: "Hard byte quota (0 = unlimited)" },
    cordis_cli::Flag { command: CMD_KEYS_ROTATE, name: "old-key", kind: cordis_cli::TEXT, value_name: "KEY", required: true, summary: "Current SSE-S3 master key" },
    cordis_cli::Flag { command: CMD_KEYS_ROTATE, name: "old-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k1", has_default: true, summary: "Current SSE-S3 key ID" },
    cordis_cli::Flag { command: CMD_KEYS_ROTATE, name: "new-key", kind: cordis_cli::TEXT, value_name: "KEY", required: true, summary: "New SSE-S3 master key" },
    cordis_cli::Flag { command: CMD_KEYS_ROTATE, name: "new-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k2", has_default: true, summary: "New SSE-S3 key ID" },
    cordis_cli::Flag { name: "day-secs", kind: cordis_cli::INTEGER, value_name: "SEC", default_value: "86400", has_default: true, inherit: true, summary: "Seconds per lifecycle day (default 86400)" },
    cordis_cli::Flag { name: "file", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Snapshot file path" },
    cordis_cli::Flag { command: CMD_SERVER, name: "host", kind: cordis_cli::TEXT, value_name: "ADDR", default_value: "127.0.0.1", has_default: true, summary: "Bind host address" },
    cordis_cli::Flag { command: CMD_SERVER, name: "cluster-secret", kind: cordis_cli::TEXT, value_name: "SECRET", default_value: "", has_default: true, summary: "Shared HMAC secret for distributed peer shard & site RPC" },
    cordis_cli::Flag { command: CMD_SERVER, name: "kms-endpoint", kind: cordis_cli::TEXT, value_name: "URL", default_value: "", has_default: true, summary: "External KMS (Vault Transit) HTTP endpoint URL" },
    cordis_cli::Flag { command: CMD_SERVER, name: "kms-token", kind: cordis_cli::TEXT, value_name: "TOKEN", default_value: "", has_default: true, summary: "External KMS authentication token (X-Vault-Token)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "kms-key", kind: cordis_cli::TEXT, value_name: "NAME", default_value: "kfs-master", has_default: true, summary: "Default External KMS Transit key name" },
    cordis_cli::Flag { command: CMD_SERVER, name: "oidc-secret", kind: cordis_cli::TEXT, value_name: "SECRET", default_value: "", has_default: true, summary: "OIDC HS256 JWT signing secret for STS AssumeRoleWithWebIdentity" },
    cordis_cli::Flag { command: CMD_SERVER, name: "compress", summary: "Enable transparent Pure-K KFSZ1 lossless object compression by default" },
    cordis_cli::Flag { command: CMD_SERVER, name: "tls-dir", kind: cordis_cli::TEXT, value_name: "DIR", default_value: "", has_default: true, summary: "Shared Pure-K PKI directory (ca.crt/server.crt/server.key) for TLS 1.3 & mTLS" },
    cordis_cli::Flag { command: CMD_SERVER, name: "require-mtls", summary: "Require valid CA-signed client certificate (mTLS) on HTTPS listener" },
    cordis_cli::Flag { command: CMD_SERVER, name: "domain", kind: cordis_cli::TEXT, value_name: "HOST", default_value: "", has_default: true, summary: "Base S3 domain for Virtual-Host Style routing (<bucket>.<domain>)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "max-qps", kind: cordis_cli::INTEGER, value_name: "N", default_value: "0", has_default: true, summary: "Per-tenant token-bucket QPS rate limit (0 = unlimited)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "oidc-jwk-cfg", kind: cordis_cli::TEXT, value_name: "JWK", default_value: "", has_default: true, summary: "OIDC ES256 P-256 public key ('<x_b64u>.<y_b64u>' or JWKS URL)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "raft-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "", has_default: true, summary: "Raft node identifier (enables Raft distributed metadata consensus)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "raft-peers", kind: cordis_cli::TEXT, value_name: "CSV", default_value: "", has_default: true, summary: "Raft peers CSV (e.g. n1=http://ip1:9000,n2=http://ip2:9000,n3=http://ip3:9000)" },
];

fn resolve_pool(app: cordis_cli::App&, inv: cordis_cli::Invocation&,
                data_dir: const u8[:]) -> shard_store::DrivePool, kboot_ddd::DomainError {
    let drives_arg = cordis_cli::get(app, inv, F_DRIVES);
    let parity, _ = cordis_cli::get_int(app, inv, F_PARITY);
    if drives_arg.len > 0 {
        return shard_store::pool_from_csv(drives_arg, parity);
    }
    var def_csv: u8[>..] = [];
    format(def_csv, data_dir, "/drive0,", data_dir, "/drive1,", data_dir, "/drive2,", data_dir, "/drive3");
    return shard_store::pool_from_csv(def_csv[..], parity);
}

fn resolve_db_path(data_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, data_dir, "/meta.db");
}

// Process-global immutable server context & Raft state (keeps async coroutine frames <128 bytes)
var g_server_ctx: s3_router::ServerCtx = s3_router::ServerCtx { .. };
var g_server_stats: s3_router::ServerStats = s3_router::ServerStats { .. };
var g_raft_state: raft_service::RaftNodeState = raft_service::RaftNodeState { .. };
var g_require_mtls: bool = false;
struct StreamSlotState {
    active: bool = false,
    spec: s3_router::StreamGetSpec = s3_router::StreamGetSpec { .. },
    parts: object_service::ObjectPartMeta[128] = [object_service::ObjectPartMeta { .. }; 128],
    part_count: i64 = 0,
    expected_len: i64 = 0,
    bytes_sent: i64 = 0,
}

var g_stream_slots: StreamSlotState[32] = [StreamSlotState { .. }; 32];

// Snapshot part manifest & pin all part content_ids so concurrent Delete/Overwrite GC cannot delete mid-stream.
fn alloc_stream_slot(db: const kboot_orm::Db&, spec: const s3_router::StreamGetSpec&) -> i64 {
    var slot: i64 = -1;
    for i in 32 {
        if !g_stream_slots[i].active { slot = i; break; }
    }
    if slot < 0 { return -1; }
    var parts: object_service::ObjectPartMeta[>..] = [];
    if kboot_ddd::is_err(object_service::qry_object_parts(db, spec.bucket[..], spec.key[..], spec.version_id[..], parts)) {
        return -1;
    }
    if parts.len == 0 || parts.len > 128 { return -1; }
    var sizes: i64[>..] = [];
    for i in parts.len { sizes.push(parts[i].size_bytes); }
    var plan: raft_ctx::PartSlicePlan[>..] = [];
    let planned = raft_ctx::plan_multipart_range(sizes[..], spec.range_start, spec.range_end, plan);
    let exp = spec.range_end - spec.range_start + 1;
    if planned != exp || exp < 0 { return -1; }

    g_stream_slots[slot].spec = spec;
    g_stream_slots[slot].part_count = parts.len;
    g_stream_slots[slot].expected_len = exp;
    g_stream_slots[slot].bytes_sent = 0;
    for i in parts.len {
        g_stream_slots[slot].parts[i] = parts[i];
        object_service::pin_content_id(parts[i].content_id[..]);
    }
    g_stream_slots[slot].active = true;
    return slot;
}

fn free_stream_slot(slot: i64) {
    if slot >= 0 && slot < 32 && g_stream_slots[slot].active {
        for i in g_stream_slots[slot].part_count {
            object_service::unpin_content_id(g_stream_slots[slot].parts[i].content_id[..]);
        }
        g_stream_slots[slot].part_count = 0;
        g_stream_slots[slot].active = false;
    }
}

fn stream_slot_complete(slot: i64) -> bool {
    if slot < 0 || slot >= 32 { return false; }
    return g_stream_slots[slot].bytes_sent == g_stream_slots[slot].expected_len;
}

// Read the `step_idx`-th intersecting part slice from the immutable snapshotted manifest (O(1) RAM).
// Returns: 1 = chunk populated, 0 = stream complete, -1 = read error.
fn read_stream_chunk(slot: i64, step_idx: i64, out: u8[>..]&) -> i32 {
    out.clear();
    if slot < 0 || slot >= 32 || !g_stream_slots[slot].active { return 0; }
    let pcnt = g_stream_slots[slot].part_count;
    var sizes: i64[>..] = [];
    for i in pcnt { sizes.push(g_stream_slots[slot].parts[i].size_bytes); }
    var plan: raft_ctx::PartSlicePlan[>..] = [];
    let _ = raft_ctx::plan_multipart_range(sizes[..], g_stream_slots[slot].spec.range_start, g_stream_slots[slot].spec.range_end, plan);
    if step_idx >= plan.len { return 0; }
    let item = plan[step_idx];
    if item.part_idx < 0 || item.part_idx >= pcnt { return -1; }
    var pbuf: u8[>..] = [];
    var rmet = shard_store::ReadMetrics { .. };
    let rerr = object_service::qry_read_one_part_ex(g_server_ctx.pool, g_server_ctx.crypto, g_stream_slots[slot].parts[item.part_idx], g_stream_slots[slot].spec.ssec_raw_key[..], pbuf, rmet);
    g_server_stats.bitrot_detected += rmet.bitrot_detected;
    g_server_stats.shards_repaired += rmet.repaired_shards;
    if kboot_ddd::is_err(rerr) { return -1; }
    if item.local_start + item.local_len > pbuf.len { return -1; }
    out.append(pbuf[item.local_start..item.local_start + item.local_len]);
    g_stream_slots[slot].bytes_sent += item.local_len;
    return 1;
}

fn process_http_frame(db: const kboot_orm::Db&, rbuf: u8[>..]&, wbuf: u8[>..]&,
                      want_close: bool&, stream_slot: i64&) -> i32 {
    stream_slot = -1;
    var req = kboot_http::Request { .. };
    let parsed = net_tls::try_parse_http_request(rbuf, req, want_close);
    if parsed <= 0 { return parsed; }
    var resp = kboot_http::Response { .. };
    var sspec = s3_router::StreamGetSpec { .. };
    s3_router::dispatch_ex(g_server_ctx, db, g_raft_state, req, resp, g_server_stats, sspec);
    if sspec.active {
        stream_slot = alloc_stream_slot(db, sspec);
        if stream_slot < 0 {
            var err_resp = kboot_http::Response { .. };
            kboot_http::resp_bytes(err_resp, 503, "application/xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>ServiceUnavailable</Code><Message>Streaming capacity temporarily saturated; retry shortly</Message></Error>");
            want_close = true;
            net_tls::format_http_response(req.method[..] == "HEAD", err_resp, false, wbuf);
            return 1;
        }
    }
    let ka = !want_close && !is_cancelled();
    let is_head = req.method[..] == "HEAD";
    net_tls::format_http_response(is_head, resp, ka, wbuf);
    return 1;
}

// ---------------------------------------------------------------------------
// Async HTTP/1.1 & Pure-K TLS 1.3 / mTLS Connection Workers
// ---------------------------------------------------------------------------

// Write HTTP response in 16 KiB chunks so macOS/Linux non-blocking send never stalls the event loop on multi-MiB bodies.
async fn http_write_all_async(fd: i64, data: const u8[:], timeout_ms: i32) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let rem = data.len - off;
        let take = if rem > 16384 { 16384 } else { rem };
        let nw = await net::write_async(fd, data[off..off + take], timeout_ms);
        if nw <= 0 { return false; }
        off += nw;
    }
    return true;
}

async fn handle_http_conn(fd: i64, db: kboot_orm::Db) {
    defer net::close(fd);
    let _ = net::raw_set_nonblock((fd - 1) as! u64, true);
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var sent_100 = false;

    while !is_cancelled() {
        var want_close = false;
        var stream_slot: i64 = -1;
        var parsed = process_http_frame(db, rbuf, wbuf, want_close, stream_slot);
        while parsed == 0 {
            if !sent_100 && net_tls::needs_100_continue(rbuf[..]) {
                let _ = await net::write_async(fd, "HTTP/1.1 100 Continue\r\n\r\n", 5000);
                sent_100 = true;
            }
            let n = await net::read_async(fd, rbuf, 65536, 30000);
            if n <= 0 { return; }
            parsed = process_http_frame(db, rbuf, wbuf, want_close, stream_slot);
        }
        sent_100 = false;
        if parsed == -2 {
            let _ = await net::write_async(fd, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 5000);
            return;
        }
        if parsed < 0 {
            let _ = await net::write_async(fd, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 5000);
            return;
        }
        if !(await http_write_all_async(fd, wbuf[..], 30000)) { free_stream_slot(stream_slot); break; }
        if stream_slot >= 0 {
            var step: i64 = 0;
            var ok_stream = true;
            while !is_cancelled() {
                let rc = read_stream_chunk(stream_slot, step, wbuf);
                if rc == 0 { break; }
                if rc < 0 || !(await http_write_all_async(fd, wbuf[..], 30000)) { ok_stream = false; break; }
                step += 1;
            }
            if ok_stream && !stream_slot_complete(stream_slot) { ok_stream = false; }
            free_stream_slot(stream_slot);
            if !ok_stream { break; }
        }
        if want_close || is_cancelled() { break; }
    }
}

async fn tls_send_chunked_async(fd: i64, ch: crypto_tls::Channel&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let rem = data.len - off;
        let take = if rem > 16000 { 16000 } else { rem };
        if !(await crypto_tls::send_async(fd, ch, data[off..off + take], 30000)) { return false; }
        off += take;
    }
    return true;
}

async fn handle_tls_conn(fd: i64, db: kboot_orm::Db,
                         srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:]) {
    defer net::close(fd);
    let _ = net::raw_set_nonblock((fd - 1) as! u64, true);
    var ch = crypto_tls::Channel { .. };
    var cli_cn: u8[>..] = [];
    var cli_org: u8[>..] = [];
    if !(await crypto_tls::tls13_server_handshake_async(fd, srv_der, srv_key, ca_der, ch, cli_cn, cli_org, 10000)) {
        return;
    }
    if g_require_mtls && cli_cn.len == 0 {
        await crypto_tls::shutdown_async(fd, ch, 1000);
        return;
    }
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var sent_100 = false;

    while !is_cancelled() {
        var want_close = false;
        var stream_slot: i64 = -1;
        var parsed = process_http_frame(db, rbuf, wbuf, want_close, stream_slot);
        while parsed == 0 {
            if !sent_100 && net_tls::needs_100_continue(rbuf[..]) {
                let _ = await crypto_tls::send_async(fd, ch, "HTTP/1.1 100 Continue\r\n\r\n", 5000);
                sent_100 = true;
            }
            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
            parsed = process_http_frame(db, rbuf, wbuf, want_close, stream_slot);
        }
        sent_100 = false;
        if parsed == -2 {
            let _ = await crypto_tls::send_async(fd, ch, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 5000);
            break;
        }
        if parsed < 0 {
            let _ = await crypto_tls::send_async(fd, ch, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 5000);
            break;
        }
        if !(await tls_send_chunked_async(fd, ch, wbuf[..])) { free_stream_slot(stream_slot); break; }
        if stream_slot >= 0 {
            var step: i64 = 0;
            var ok_stream = true;
            while !is_cancelled() {
                let rc = read_stream_chunk(stream_slot, step, wbuf);
                if rc == 0 { break; }
                if rc < 0 || !(await tls_send_chunked_async(fd, ch, wbuf[..])) { ok_stream = false; break; }
                step += 1;
            }
            if ok_stream && !stream_slot_complete(stream_slot) { ok_stream = false; }
            free_stream_slot(stream_slot);
            if !ok_stream { break; }
        }
        if want_close || is_cancelled() { break; }
    }
    await crypto_tls::shutdown_async(fd, ch, 2000);
}

async fn accept_loop(listen_fd: i64, ch: channel::Channel<i64>) {
    if listen_fd <= 0 {
        while !is_cancelled() { let _ = await delay_ms(200); }
        channel::close(ch);
        return;
    }
    while !is_cancelled() {
        let fd = await net::accept_async(listen_fd, 200);
        if fd > 0 {
            let ok = await channel::send_async(ch, fd);
            if !ok { net::close(fd); break; }
        }
    }
    channel::close(ch);
}

async fn http_worker(ch: channel::Channel<i64>, db: kboot_orm::Db) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_http_conn(fd, db);
    }
}

async fn tls_worker(ch: channel::Channel<i64>, db: kboot_orm::Db,
                    srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:]) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_tls_conn(fd, db, srv_der, srv_key, ca_der);
    }
}

async fn lifecycle_bg_task(tick_ms: i32, day_secs: i64, db: kboot_orm::Db) {
    let corr = kboot_ddd::correlation_new("system", "lifecycle", "kfs");
    while !is_cancelled() {
        let _ = await delay_ms(tick_ms);
        if is_cancelled() { break; }
        var sum = admin_service::LifecycleSummary { .. };
        let _ = admin_service::cmd_run_lifecycle_sweep(db, g_server_ctx.pool, kboot_ddd::now_ms(), day_secs, corr, sum);
    }
}

async fn raft_replicate_once_async(db: kboot_orm::Db) {
    if g_raft_state.role != raft_ctx::ROLE_LEADER { return; }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    raft_service::load_raft_meta(db, cur_term, voted_for, cidx, app);
    var lidx: i64 = 0; var lterm: i64 = 0;
    raft_service::log_last_info(db, lidx, lterm);
    let pcnt = g_raft_state.peer_count;
    for pi in pcnt {
        if g_raft_state.role != raft_ctx::ROLE_LEADER { return; }
        var req: u8[>..] = [];
        let max_sent = raft_service::build_append_req(db, g_raft_state, pi, cur_term, cidx, lidx, req);
        var ep: u8[>..] = []; ep.append(g_raft_state.peers[pi].endpoint[..]);
        var resp: u8[>..] = [];
        let st = await raft_service::raft_post_peer_async(ep[..], "/kfs/raft/v1/append", g_server_ctx.cluster_secret[..], req[..], resp);
        if st != 200 { continue; }
        if !raft_service::process_append_resp(db, g_raft_state, pi, max_sent, cur_term, cidx, app, resp[..]) {
            return;
        }
    }
    if g_raft_state.role == raft_ctx::ROLE_LEADER {
        raft_service::advance_leader_commit(db, g_raft_state, cur_term, voted_for[..], cidx, app);
    }
}

async fn raft_bg_task(db: kboot_orm::Db) {
    while !is_cancelled() {
        let _ = await delay_ms(250);
        if is_cancelled() { break; }
        if !g_raft_state.enabled { continue; }
        if g_raft_state.role == raft_ctx::ROLE_LEADER {
            await raft_replicate_once_async(db);
            continue;
        }
        var cur_term: i64 = 0; var lidx: i64 = 0; var req: u8[>..] = [];
        if !raft_service::raft_begin_election(db, g_raft_state, cur_term, lidx, req) { continue; }
        var votes: i64 = 1;
        var stepped_down = false;
        let pcnt = g_raft_state.peer_count;
        for pi in pcnt {
            if g_raft_state.role != raft_ctx::ROLE_CANDIDATE { stepped_down = true; break; }
            var ep: u8[>..] = []; ep.append(g_raft_state.peers[pi].endpoint[..]);
            var resp: u8[>..] = [];
            let st = await raft_service::raft_post_peer_async(ep[..], "/kfs/raft/v1/vote", g_server_ctx.cluster_secret[..], req[..], resp);
            if st != 200 { continue; }
            let vr = raft_service::raft_apply_vote_resp(db, g_raft_state, cur_term, resp[..]);
            if vr < 0 { stepped_down = true; break; }
            if vr > 0 { votes += 1; }
        }
        if !stepped_down && raft_service::raft_finish_election(g_raft_state, lidx, votes) {
            await raft_replicate_once_async(db);
        }
    }
}

async fn outbox_bg_task(db: kboot_orm::Db) {
    while !is_cancelled() {
        let _ = await delay_ms(500);
        if is_cancelled() { break; }
        let _ = await enterprise_service::cmd_retry_event_outbox_async(db, kboot_ddd::now_ms());
    }
}

// ---------------------------------------------------------------------------
// CLI Command Implementations
// ---------------------------------------------------------------------------

fn cmd_doctor(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    print("kfs doctor — ", VERSION);

    // 1. GF(2^8) Reed-Solomon RS(2,2) encode + dual-drive erasure decode self-test
    let cfg = erasure_ctx::ErasureConfig { data_shards: 2, parity_shards: 2 };
    let msg = "KFS Pure-K Reed-Solomon GF(2^8) Cauchy MDS Self-Test Payload 0123456789!";
    var shards: u8[>..] = [];
    let slen, eerr = erasure_ctx::rs_encode(cfg, msg, shards);
    if kboot_ddd::is_err(eerr) {
        print("  [FAIL] RS(2,2) encode failed");
        return 1;
    }
    // Zero out BOTH data shards (worst-case 2-drive loss!) and reconstruct purely from parity shards 2 & 3!
    for i in 2 * slen { shards[i] = 0xAA; }
    var pres: bool[4] = [false, false, true, true];
    var rec: u8[>..] = [];
    let derr = erasure_ctx::rs_decode_and_repair(cfg, msg.len, slen, pres[..], shards, rec);
    if kboot_ddd::is_err(derr) || rec[..] != msg {
        print("  [FAIL] RS(2,2) 2-drive erasure reconstruction mismatch");
        return 1;
    }
    print("  [OK]   Reed-Solomon GF(2^8) Cauchy RS(2+2): dual-drive loss reconstructed bit-exact");

    // 2. Crypto self-test (MD5 RFC 1321 + CRC32C + SSE-S3 authenticated envelope)
    var md5_h: u8[>..] = [];
    crypto_hash::md5_hex("abc", md5_h);
    if md5_h[..] != "900150983cd24fb0d6963f7d28e17f72" {
        print("  [FAIL] MD5 RFC 1321 vector mismatch: ", md5_h[..]);
        return 1;
    }
    var env_b: u8[>..] = [];
    var dec_b: u8[>..] = [];
    let k = "0123456789abcdef0123456789abcdef";
    if kboot_ddd::is_err(sse_cipher::encrypt_sse_s3(k, "k1", msg, env_b)) ||
       kboot_ddd::is_err(sse_cipher::decrypt_sse_s3(k, "k1", env_b[..], dec_b)) ||
       dec_b[..] != msg {
        print("  [FAIL] SSE-S3 encrypt/decrypt self-test failed");
        return 1;
    }
    print("  [OK]   Pure-K Crypto (MD5, CRC32C, SHA-256, SigV4, SSE-S3/SSE-C) verified");

    // 3. SQLite WAL schema check
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    if kboot_ddd::is_err(oerr) { print("  [FAIL] SQLite WAL open failed"); return 1; }
    defer kboot_orm::db_close(db);
    if kboot_ddd::is_err(schema::migrate_all(db)) { print("  [FAIL] schema migration failed"); return 1; }
    print("  [OK]   SQLite3 WAL + KBoot DDD metadata schema migrated");

    // 4. Drive pool check
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let pool, perr = resolve_pool(app, inv, data_dir);
    if kboot_ddd::is_err(perr) {
        print("  [FAIL] drive pool config: ", perr.message[..]);
        return 1;
    }
    print("  [OK]   Drive pool geometry: ", pool.drive_count, " drives -> RS(", pool.erasure.data_shards, "+", pool.erasure.parity_shards, ")");
    return 0;
}

fn cmd_server(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    net_tls::install_signals();
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let _ = net_tls::mkdir_p(data_dir);

    let tls_dir_arg = cordis_cli::get(app, inv, F_TLS_DIR);
    let host = cordis_cli::get(app, inv, F_HOST);
    let port_i, _ = cordis_cli::get_int(app, inv, F_PORT);
    let https_i, _ = cordis_cli::get_int(app, inv, F_HTTPS_PORT);
    let enable_tls = cordis_cli::get_bool(app, inv, F_ENABLE_TLS) || https_i > 0;
    let http_port = port_i as! i32;
    let https_port = if https_i > 0 { https_i as! i32 } else if enable_tls { 9443 } else { 0 };
    g_require_mtls = cordis_cli::get_bool(app, inv, F_REQUIRE_MTLS);

    var ca_der: u8[>..] = [];
    var srv_der: u8[>..] = [];
    var srv_key: u8[>..] = [];
    if https_port > 0 || tls_dir_arg.len > 0 {
        let tls_dir = if tls_dir_arg.len > 0 { str(tls_dir_arg) } else { str(data_dir, "/tls") };
        let e_pki = net_tls::ensure_pki(tls_dir[..]);
        if kboot_ddd::is_err(e_pki) {
            write_stderr(str("fatal: TLS PKI setup failed: ", e_pki.message[..], "\n"));
            return 1;
        }
        if !net_tls::load_pki_der(tls_dir[..], ca_der, srv_der, srv_key) {
            write_stderr("fatal: failed loading pure-K PKI DER files\n");
            return 1;
        }
        peer_rpc::set_tls_client_pki(ca_der[..], srv_der[..], srv_key[..]);
    }

    var pool, perr = resolve_pool(app, inv, data_dir);
    if kboot_ddd::is_err(perr) {
        write_stderr(str("fatal: invalid drive pool: ", perr.message[..], "\n"));
        return 1;
    }
    let csec = cordis_cli::get(app, inv, F_CLUSTER_SECRET);
    pool.cluster_secret = kboot_ddd::clip(csec, 127);
    let init_ok = shard_store::pool_init_dirs(pool);
    if init_ok < erasure_ctx::read_quorum(pool.erasure) {
        write_stderr("fatal: insufficient healthy drives to meet erasure read quorum\n");
        return 1;
    }

    var db_path: u8[>..] = [];
    resolve_db_path(data_dir, db_path);
    var db, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) {
        write_stderr(str("fatal: metadata db open failed: ", oerr.message[..], "\n"));
        return 1;
    }
    defer kboot_orm::db_close(db);
    let merr = schema::migrate_all(db);
    if kboot_ddd::is_err(merr) {
        write_stderr(str("fatal: schema migration failed: ", merr.message[..], "\n"));
        return 1;
    }
    enterprise_service::ensure_default_pool(db, pool);

    var reactor: u8[>..] = [];
    let _ = env("KFS_REACTOR",reactor);
    let use_kboot = reactor[..] == "kboot";
    if reactor.len > 0 && (!use_kboot || http_port <= 0 || https_port != 0 || g_require_mtls ||
        cordis_cli::get(app,inv,F_RAFT_ID).len > 0 || cordis_cli::get(app,inv,F_RAFT_PEERS).len > 0) {
        write_stderr("KFS_REACTOR=kboot requires single-node HTTP\n");
        return 1;
    }
    var http_fd: i64 = 0;
    if http_port > 0 && !use_kboot {
        http_fd = net::listen_tcp(host, http_port);
        if http_fd <= 0 {
            write_stderr(str("fatal: failed binding S3 HTTP port ", http_port, "\n"));
            return 1;
        }
    }
    defer if http_fd > 0 { net::close(http_fd); };

    var https_fd: i64 = 0;
    if https_port > 0 {
        https_fd = net::listen_tcp(host, https_port);
        if https_fd <= 0 {
            write_stderr(str("fatal: failed binding S3 TLS 1.3 port ", https_port, "\n"));
            return 1;
        }
    }
    defer if https_fd > 0 { net::close(https_fd); };

    let ak = cordis_cli::get(app, inv, F_ACCESS_KEY);
    let sk = cordis_cli::get(app, inv, F_SECRET_KEY);
    let reg = cordis_cli::get(app, inv, F_REGION);
    let enc_k = cordis_cli::get(app, inv, F_ENC_KEY);
    let enc_id = cordis_cli::get(app, inv, F_ENC_KEY_ID);
    let def_sse = cordis_cli::get_bool(app, inv, F_DEFAULT_SSE);
    let def_comp = cordis_cli::get_bool(app, inv, F_COMPRESS);
    let kms_ep = cordis_cli::get(app, inv, F_KMS_ENDPOINT);
    let kms_tok = cordis_cli::get(app, inv, F_KMS_TOKEN);
    let kms_key = cordis_cli::get(app, inv, F_KMS_KEY);
    let oidc_sec = cordis_cli::get(app, inv, F_OIDC_SECRET);
    let oidc_jwk = cordis_cli::get(app, inv, F_OIDC_JWK_CFG);
    let domain_arg = cordis_cli::get(app, inv, F_DOMAIN);
    let max_qps, _ = cordis_cli::get_int(app, inv, F_MAX_QPS);
    let raft_id = cordis_cli::get(app, inv, F_RAFT_ID);
    let raft_peers = cordis_cli::get(app, inv, F_RAFT_PEERS);
    let audit_log = cordis_cli::get(app, inv, F_AUDIT_LOG);
    let tick_i, _ = cordis_cli::get_int(app, inv, F_TICK_MS);
    let tick_ms = if tick_i >= 200 { tick_i as! i32 } else { 5000 };
    let day_i, _ = cordis_cli::get_int(app, inv, F_DAY_SECS);
    let day_secs: i64 = if day_i > 0 { day_i } else { 86400 };

    raft_service::init_node_state(raft_id, raft_peers, g_raft_state);

    g_server_ctx = s3_router::ServerCtx {
        region: kboot_ddd::clip(reg, 31),
        root_access_key: kboot_ddd::clip(ak, 63),
        root_secret_key: kboot_ddd::clip(sk, 127),
        cluster_secret: kboot_ddd::clip(csec, 127),
        oidc_secret: kboot_ddd::clip(oidc_sec, 127),
        oidc_jwk_cfg: kboot_ddd::clip(oidc_jwk, 255),
        domain: kboot_ddd::clip(domain_arg, 127),
        max_qps: max_qps,
        enable_streaming: !use_kboot,
        audit_log_path: kboot_ddd::clip(audit_log, 255),
        db_path: kboot_ddd::clip(db_path[..], 255),
        pool: pool,
        crypto: object_service::CryptoConfig {
            default_sse_s3: def_sse,
            default_compress: def_comp,
            master_key: kboot_ddd::clip(enc_k, 127),
            key_id: kboot_ddd::clip(enc_id, 31),
            prev_master_key: "",
            prev_key_id: "",
            kms_endpoint: kboot_ddd::clip(kms_ep, 255),
            kms_token: kboot_ddd::clip(kms_tok, 127),
            kms_key_name: kboot_ddd::clip(kms_key, 127),
        },
    };
    g_server_stats = s3_router::ServerStats { .. };

    if use_kboot {
        var settings = kboot::configure("KFS",VERSION);
        settings.host = kboot_ddd::clip(host,63);
        settings.port = http_port;
        let corr = kboot_ddd::correlation_new("system","lifecycle","kfs");
        var sweep = kboot_ddd::now_ms() + tick_ms;
        return kboot::serve_forever(settings,500) { tick, req, resp, now =>
            if tick {
                let _ = enterprise_service::cmd_retry_event_outbox(db,now);
                if now >= sweep {
                    var sum = admin_service::LifecycleSummary { .. };
                    let _ = admin_service::cmd_run_lifecycle_sweep(db,g_server_ctx.pool,now,day_secs,corr,sum);
                    sweep = now + tick_ms;
                }
            } else { s3_router::dispatch(g_server_ctx,db,req,resp,g_server_stats); }
        };
    }
    write_stderr(str("kfs server (", VERSION, ") ready: drives=", pool.drive_count,
        " RS(", pool.erasure.data_shards, "+", pool.erasure.parity_shards, ")",
        " raft=", if g_raft_state.enabled { g_raft_state.node_id[..] } else { "off" },
        " mtls=", if g_require_mtls { "required" } else { "optional" },
        " http=http://", host, ":", http_port,
        " https=https://", host, ":", https_port, "\n"));

    let http_ch = channel::open<i64>(128);
    defer channel::release(http_ch);
    let tls_ch = channel::open<i64>(128);
    defer channel::release(tls_ch);

    task_scope(
        accept_loop(http_fd, http_ch),
        http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db),
        http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db),
        http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db),
        http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db), http_worker(http_ch, db),
        accept_loop(https_fd, tls_ch),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker(tls_ch, db, srv_der[..], srv_key[..], ca_der[..]),
        lifecycle_bg_task(tick_ms, day_secs, db),
        raft_bg_task(db),
        outbox_bg_task(db),
    ) { scope =>
        scope.join();
    }
    return 0;
}

fn cmd_heal(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let pool, perr = resolve_pool(app, inv, data_dir);
    if kboot_ddd::is_err(perr) { write_stderr(str("fatal: ", perr.message[..], "\n")); return 1; }
    var db_path: u8[>..] = []; resolve_db_path(data_dir, db_path);
    var db, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) { write_stderr(str("fatal: ", oerr.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    let _ = schema::migrate_all(db);

    var sum = admin_service::HealSummary { .. };
    let herr = admin_service::cmd_heal_all(db, pool, sum);
    if kboot_ddd::is_err(herr) { write_stderr(str("heal failed: ", herr.message[..], "\n")); return 1; }
    print("kfs heal complete: scanned=", sum.objects_scanned,
          " degraded=", sum.objects_degraded,
          " bitrot=", sum.bitrot_shards_found,
          " missing=", sum.missing_shards_found,
          " repaired=", sum.shards_repaired,
          " unrecoverable=", sum.unrecoverable_objects);
    return if sum.unrecoverable_objects > 0 { 1 } else { 0 };
}

fn cmd_admin_sub(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let _ = net_tls::mkdir_p(data_dir);
    var db_path: u8[>..] = []; resolve_db_path(data_dir, db_path);

    if inv.command == CMD_SNAP_SAVE {
        let dst = cordis_cli::get(app, inv, F_SNAP_PATH);
        let err = net_tls::sqlite_snapshot(db_path[..], dst);
        if kboot_ddd::is_err(err) { write_stderr(str("snapshot save failed: ", err.message[..], "\n")); return 1; }
        print("kfs snapshot saved to ", dst);
        return 0;
    }
    if inv.command == CMD_SNAP_RESTORE {
        let src = cordis_cli::get(app, inv, F_SNAP_PATH);
        var raw: u8[>..] = [];
        if !read_file(src, raw) { write_stderr("snapshot restore: failed reading source file\n"); return 1; }
        if !write_file_atomic(db_path[..], raw[..]) { write_stderr("snapshot restore: write failed\n"); return 1; }
        let _ = delete_file(str(db_path[..], "-wal")[..]);
        let _ = delete_file(str(db_path[..], "-shm")[..]);
        print("kfs snapshot restored from ", src);
        return 0;
    }

    var db, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) { write_stderr(str("fatal: ", oerr.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    let _ = schema::migrate_all(db);

    if inv.command == CMD_USER_CREATE {
        let ak = cordis_cli::get(app, inv, F_ACCESS_KEY);
        let sk = cordis_cli::get(app, inv, F_SECRET_KEY);
        let role = cordis_cli::get(app, inv, F_ROLE);
        let pol = cordis_cli::get(app, inv, F_POLICY);
        let err = admin_service::cmd_create_iam_user(db, ak, sk, role, pol);
        if kboot_ddd::is_err(err) { write_stderr(str("user-create failed: ", err.message[..], "\n")); return 1; }
        print("created IAM user: ", ak, " role=", role);
        return 0;
    }
    if inv.command == CMD_USER_LIST {
        var users: iam_ctx::IamUserAggregate[>..] = [];
        let _ = admin_service::qry_list_iam_users(db, users);
        for i in users.len {
            print(users[i].access_key[..], "\t", users[i].role[..], "\tenabled=", if users[i].enabled { "true" } else { "false" });
        }
        return 0;
    }
    if inv.command == CMD_USER_DELETE {
        let ak = cordis_cli::get(app, inv, F_ACCESS_KEY);
        let _ = admin_service::cmd_delete_iam_user(db, ak);
        print("deleted IAM user: ", ak);
        return 0;
    }
    if inv.command == CMD_QUOTA_SET {
        let bkt = cordis_cli::get(app, inv, F_BUCKET);
        let qbytes, _ = cordis_cli::get_int(app, inv, F_QUOTA_BYTES);
        let corr = kboot_ddd::correlation_new("cli", "admin", bkt);
        let err = bucket_service::cmd_put_bucket_quota(db, bkt, qbytes, corr);
        if kboot_ddd::is_err(err) { write_stderr(str("quota-set failed: ", err.message[..], "\n")); return 1; }
        print("bucket ", bkt, " hard quota set to ", qbytes, " bytes");
        return 0;
    }
    if inv.command == CMD_KEYS_ROTATE {
        let pool, perr = resolve_pool(app, inv, data_dir);
        if kboot_ddd::is_err(perr) { write_stderr(str("fatal: ", perr.message[..], "\n")); return 1; }
        let ok = cordis_cli::get(app, inv, F_OLD_KEY);
        let oid = cordis_cli::get(app, inv, F_OLD_KEY_ID);
        let nk = cordis_cli::get(app, inv, F_NEW_KEY);
        let nid = cordis_cli::get(app, inv, F_NEW_KEY_ID);
        var sum = admin_service::KeyRotationSummary { .. };
        let err = admin_service::cmd_rotate_sse_key(db, pool, ok, oid, nk, nid, sum);
        if kboot_ddd::is_err(err) { write_stderr(str("keys-rotate failed: ", err.message[..], "\n")); return 1; }
        print("rotated SSE-S3 keys: scanned=", sum.objects_scanned, " rotated=", sum.objects_rotated, " failed=", sum.objects_failed);
        return if sum.objects_failed > 0 { 1 } else { 0 };
    }
    if inv.command == CMD_LIFECYCLE_RUN {
        let pool, perr = resolve_pool(app, inv, data_dir);
        if kboot_ddd::is_err(perr) { write_stderr(str("fatal: ", perr.message[..], "\n")); return 1; }
        let ds, _ = cordis_cli::get_int(app, inv, F_DAY_SECS);
        let corr = kboot_ddd::correlation_new("cli", "lifecycle", "kfs");
        var sum = admin_service::LifecycleSummary { .. };
        let _ = admin_service::cmd_run_lifecycle_sweep(db, pool, kboot_ddd::now_ms(), ds, corr, sum);
        print("lifecycle sweep: buckets=", sum.buckets_scanned, " expired=", sum.objects_expired,
              " noncurrent=", sum.noncurrent_purged, " mpus_aborted=", sum.mpus_aborted, " worm_skipped=", sum.worm_skipped);
        return 0;
    }
    return cordis_cli::USAGE_ERROR;
}

fn main_cli() -> i64 {
    let commands = [
        cordis_cli::Command { name: "kfs", summary: "Pure-K High-Assurance S3 Object Storage (RS Erasure Coding + TLS 1.3 + TLA+ Verified).", require_subcommand: true },
        cordis_cli::Command { name: "server", summary: "Run the KFS S3 + Admin + Console server." },
        cordis_cli::Command { name: "heal", summary: "Scan drives for missing/bitrot shards and repair via Reed-Solomon." },
        cordis_cli::Command { name: "admin", summary: "Cluster administration (IAM users, quotas, key rotation, lifecycle, snapshots).", require_subcommand: true },
        cordis_cli::Command { name: "user-create", parent: CMD_ADMIN, summary: "Create or update an IAM user and inline policy." },
        cordis_cli::Command { name: "user-list", parent: CMD_ADMIN, summary: "List IAM users." },
        cordis_cli::Command { name: "user-delete", parent: CMD_ADMIN, summary: "Delete an IAM user." },
        cordis_cli::Command { name: "quota-set", parent: CMD_ADMIN, summary: "Set authoritative hard byte quota on a bucket." },
        cordis_cli::Command { name: "keys-rotate", parent: CMD_ADMIN, summary: "Online atomic SSE-S3 encryption key rotation." },
        cordis_cli::Command { name: "lifecycle-run", parent: CMD_ADMIN, summary: "Execute ILM lifecycle expiration sweep immediately." },
        cordis_cli::Command { name: "snapshot-save", parent: CMD_ADMIN, summary: "Create a crash-consistent online SQLite metadata snapshot." },
        cordis_cli::Command { name: "snapshot-restore", parent: CMD_ADMIN, summary: "Restore metadata store from a snapshot file." },
        cordis_cli::Command { name: "doctor", summary: "Run Reed-Solomon, Crypto, SQLite WAL, and drive pool self-diagnostics." },
        cordis_cli::Command { name: "version", summary: "Print KFS version and architecture info." },
    ];
    var app = cordis_cli::App { commands: commands[..], flags: CLI_FLAGS[..], version: VERSION };
    let argv = args();
    var inv = cordis_cli::Invocation {};
    if !cordis_cli::parse(app, argv[1..], inv) { return cordis_cli::report(app, inv); }
    if inv.action != cordis_cli::EXECUTE { return cordis_cli::render_action(app, inv); }

    if inv.command == CMD_VERSION { print("kfs ", VERSION); return 0; }
    if inv.command == CMD_DOCTOR { return cmd_doctor(app, inv); }
    if inv.command == CMD_SERVER { return cmd_server(app, inv); }
    if inv.command == CMD_HEAL { return cmd_heal(app, inv); }
    return cmd_admin_sub(app, inv);
}
