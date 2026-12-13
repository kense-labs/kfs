// Application Layer: Pure-K Raft Distributed Metadata Consensus Engine
// Persists term, voted_for, commit_index, last_applied, and replicated log in SQLite WAL (`kfs_raft_meta`, `kfs_raft_log`).
// Anchored in RaftMetadataConsensus.tla (`ElectionSafety`, `LogMatching`, `LeaderCompleteness`, `StateMachineSafety`).

namespace raft_service;

import std;
import os;
import json;
import kboot_ddd;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.raft_ctx;
import src.infrastructure.peer_rpc;
import src.application.bucket_service;
import src.application.admin_service;

struct RaftNodeState {
    enabled: bool = false,
    node_id: u8[..63] = "",
    self_endpoint: u8[..255] = "",
    role: i64 = 0, // 0=Follower, 1=Candidate, 2=Leader
    leader_id: u8[..63] = "",
    leader_endpoint: u8[..255] = "",
    last_heartbeat_ms: i64 = 0,
    election_timeout_ms: i64 = 1400,
    peers: raft_ctx::RaftPeer[8] = [raft_ctx::RaftPeer { .. }; 8],
    peer_count: i64 = 0,
    total_nodes: i64 = 1,
}

fn role_name(role: i64) -> const u8[:] {
    if role == raft_ctx::ROLE_LEADER { return "Leader"; }
    if role == raft_ctx::ROLE_CANDIDATE { return "Candidate"; }
    return "Follower";
}

fn randomize_election_timeout(state: RaftNodeState&) {
    var rb: u8[4] = [0; 4];
    var v: i64 = 0;
    if random_bytes(rb[..]) {
        v = ((rb[0] as i64) << 24) | ((rb[1] as i64) << 16) | ((rb[2] as i64) << 8) | rb[3];
    } else {
        v = 5381 ^ kboot_ddd::now_ms();
        for c in state.node_id[..] { v = ((v << 5) + v) ^ c; }
    }
    if v < 0 { v = -v; }
    state.election_timeout_ms = 1100 + (v % 800);
}

// Parse `--raft-peers node1=http://ip1:9000,node2=http://ip2:9000,node3=http://ip3:9000`
fn init_node_state(node_id: const u8[:], peers_csv: const u8[:], state: RaftNodeState&) {
    state = RaftNodeState { .. };
    if node_id.len == 0 || peers_csv.len == 0 { return; }
    state.enabled = true;
    state.node_id = kboot_ddd::clip(node_id, 63);
    state.role = raft_ctx::ROLE_FOLLOWER;
    state.last_heartbeat_ms = kboot_ddd::now_ms();
    randomize_election_timeout(state);

    var pos: i64 = 0;
    while pos < peers_csv.len {
        let cm = find(peers_csv[pos..], ",");
        let end = if cm < 0 { peers_csv.len } else { pos + cm };
        let item = trim(peers_csv[pos..end]);
        let eq = find(item, "=");
        if eq > 0 && eq + 1 < item.len {
            let pid = trim(item[..eq]);
            let ep = trim(item[eq + 1..]);
            if pid == node_id {
                state.self_endpoint = kboot_ddd::clip(ep, 255);
            } else if state.peer_count < 8 {
                state.peers[state.peer_count] = raft_ctx::RaftPeer {
                    node_id: kboot_ddd::clip(pid, 63),
                    endpoint: kboot_ddd::clip(ep, 255),
                    next_index: 1,
                    match_index: 0,
                };
                state.peer_count += 1;
            }
        }
        if cm < 0 { break; }
        pos = end + 1;
    }
    // Always keep total_nodes consistent with tracked self + peers (max 9 nodes) so quorum stays reachable
    state.total_nodes = 1 + state.peer_count;
    if state.total_nodes == 1 {
        state.role = raft_ctx::ROLE_LEADER;
        state.leader_id = state.node_id;
        state.leader_endpoint = state.self_endpoint;
    }
}

// ---------------------------------------------------------------------------
// SQLite WAL Persistence Helpers for Raft Meta & Log
// ---------------------------------------------------------------------------

fn load_raft_meta(db: const kboot_orm::Db&, term_out: i64&, voted_out: u8[..63]&,
                  commit_out: i64&, applied_out: i64&) {
    term_out = 0; voted_out = ""; commit_out = 0; applied_out = 0;
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT current_term, voted_for, commit_index, last_applied FROM kfs_raft_meta WHERE id = 1");
    if kboot_ddd::is_err(err) { return; }
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        term_out = kboot_orm::sqlite_col_int(stmt, 0);
        var vf: u8[>..] = []; bucket_service::col_str(stmt, 1, vf);
        voted_out = kboot_ddd::clip(vf[..], 63);
        commit_out = kboot_orm::sqlite_col_int(stmt, 2);
        applied_out = kboot_orm::sqlite_col_int(stmt, 3);
    }
    kboot_orm::sqlite_finalize(stmt);
}

fn save_raft_meta(db: const kboot_orm::Db&, term: i64, voted_for: const u8[:],
                  commit_idx: i64, last_applied: i64) -> bool {
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE kfs_raft_meta SET current_term = ?, voted_for = ?, commit_index = ?, last_applied = ? WHERE id = 1");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, term);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, voted_for);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, commit_idx);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, last_applied);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return rc == kboot_orm::SQLITE_DONE;
}

fn log_last_info(db: const kboot_orm::Db&, idx_out: i64&, term_out: i64&) {
    idx_out = 0; term_out = 0;
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT log_index, term FROM kfs_raft_log ORDER BY log_index DESC LIMIT 1");
    if kboot_ddd::is_err(err) { return; }
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        idx_out = kboot_orm::sqlite_col_int(stmt, 0);
        term_out = kboot_orm::sqlite_col_int(stmt, 1);
    }
    kboot_orm::sqlite_finalize(stmt);
}

fn log_term_at(db: const kboot_orm::Db&, idx: i64) -> i64 {
    if idx <= 0 { return 0; }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT term FROM kfs_raft_log WHERE log_index = ?");
    if kboot_ddd::is_err(err) { return 0; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, idx);
    var t: i64 = 0;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        t = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return t;
}

// ---------------------------------------------------------------------------
// Deterministic State Machine Applier (Idempotent SQLite Metadata Replay)
// ---------------------------------------------------------------------------

fn apply_one_entry(db: const kboot_orm::Db&, op_kind: const u8[:], payload_json: const u8[:]) {
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(payload_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return; }
    let corr = kboot_ddd::correlation_new("raft", "raft-apply", op_kind);

    if op_kind == "CREATE_BUCKET" {
        let nm, ok = json::as_string(json::member(doc, "name"));
        let rg, _ = json::as_string(json::member(doc, "region"));
        let ow, _ = json::as_string(json::member(doc, "owner"));
        let ol, _ = json::as_bool(json::member(doc, "object_lock"));
        if ok && nm.len > 0 {
            var b = bucket_ctx::BucketAggregate { .. };
            let _ = bucket_service::cmd_create_bucket(
                db, nm, if rg.len > 0 { rg } else { "us-east-1" },
                if ow.len > 0 { ow } else { "kfsadmin" }, ol, corr, b
            );
        }
        return;
    }
    if op_kind == "DELETE_BUCKET" {
        let nm, ok = json::as_string(json::member(doc, "name"));
        if ok && nm.len > 0 {
            let _ = bucket_service::cmd_delete_bucket(db, nm, corr);
        }
        return;
    }
    if op_kind == "PUT_OBJECT_META" {
        let id, _ = json::as_string(json::member(doc, "id"));
        let bkt, ok1 = json::as_string(json::member(doc, "bucket"));
        let key, ok2 = json::as_string(json::member(doc, "key"));
        let vid, _ = json::as_string(json::member(doc, "version_id"));
        let cid, _ = json::as_string(json::member(doc, "content_id"));
        let sz, _ = json::as_i64(json::member(doc, "size_bytes"));
        let slen, _ = json::as_i64(json::member(doc, "stored_len"));
        let etag, _ = json::as_string(json::member(doc, "etag"));
        let sha, _ = json::as_string(json::member(doc, "sha256_hex"));
        let crc, _ = json::as_string(json::member(doc, "crc32c_hex"));
        let ct, _ = json::as_string(json::member(doc, "content_type"));
        let sse, _ = json::as_string(json::member(doc, "sse_mode"));
        let sk, _ = json::as_string(json::member(doc, "sse_key_id"));
        let ek, _ = json::as_i64(json::member(doc, "erasure_k"));
        let em, _ = json::as_i64(json::member(doc, "erasure_m"));
        let ss, _ = json::as_i64(json::member(doc, "shard_size"));
        let rmode, _ = json::as_string(json::member(doc, "retention_mode"));
        let runtil, _ = json::as_i64(json::member(doc, "retain_until_sec"));
        let lhold, _ = json::as_bool(json::member(doc, "legal_hold"));
        let umeta, _ = json::as_string(json::member(doc, "user_meta_json"));
        let seq, _ = json::as_i64(json::member(doc, "seq"));
        if !(ok1 && ok2) { return; }
        let eff_vid = if vid.len > 0 { vid } else { "null" };

        // Compute quota delta idempotently so re-applying the same entry never double-counts bucket used_bytes
        var old_sz: i64 = 0;
        var had_row = false;
        let sq, eq = kboot_orm::db_prepare(db,
            "SELECT size_bytes, is_delete_marker FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND version_id = ?");
        if !kboot_ddd::is_err(eq) {
            let _ = kboot_orm::sqlite_bind_text(sq, 1, bkt);
            let _ = kboot_orm::sqlite_bind_text(sq, 2, key);
            let _ = kboot_orm::sqlite_bind_text(sq, 3, eff_vid);
            if kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW {
                if kboot_orm::sqlite_col_int(sq, 1) == 0 {
                    had_row = true;
                    old_sz = kboot_orm::sqlite_col_int(sq, 0);
                }
            }
            kboot_orm::sqlite_finalize(sq);
        }

        let now_m = kboot_ddd::now_ms();
        let su, eu = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND version_id != ? AND is_latest = 1");
        if !kboot_ddd::is_err(eu) {
            let _ = kboot_orm::sqlite_bind_int(su, 1, now_m);
            let _ = kboot_orm::sqlite_bind_text(su, 2, bkt);
            let _ = kboot_orm::sqlite_bind_text(su, 3, key);
            let _ = kboot_orm::sqlite_bind_text(su, 4, eff_vid);
            let _ = kboot_orm::sqlite_step(su);
            kboot_orm::sqlite_finalize(su);
        }

        let si, ei = kboot_orm::db_prepare(db,
            "INSERT OR REPLACE INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
        if kboot_ddd::is_err(ei) { return; }
        let _ = kboot_orm::sqlite_bind_text(si, 1, if id.len > 0 { id } else { cid });
        let _ = kboot_orm::sqlite_bind_text(si, 2, bkt);
        let _ = kboot_orm::sqlite_bind_text(si, 3, key);
        let _ = kboot_orm::sqlite_bind_text(si, 4, eff_vid);
        let _ = kboot_orm::sqlite_bind_text(si, 5, cid);
        let _ = kboot_orm::sqlite_bind_int(si, 6, sz);
        let _ = kboot_orm::sqlite_bind_int(si, 7, if slen > 0 { slen } else { sz });
        let _ = kboot_orm::sqlite_bind_text(si, 8, etag);
        let _ = kboot_orm::sqlite_bind_text(si, 9, sha);
        let _ = kboot_orm::sqlite_bind_text(si, 10, crc);
        let _ = kboot_orm::sqlite_bind_text(si, 11, if ct.len > 0 { ct } else { "application/octet-stream" });
        let _ = kboot_orm::sqlite_bind_text(si, 12, if umeta.len > 0 { umeta } else { "{}" });
        let _ = kboot_orm::sqlite_bind_text(si, 13, if sse.len > 0 { sse } else { "NONE" });
        let _ = kboot_orm::sqlite_bind_text(si, 14, sk);
        let _ = kboot_orm::sqlite_bind_int(si, 15, if ek > 0 { ek } else { 1 });
        let _ = kboot_orm::sqlite_bind_int(si, 16, em);
        let _ = kboot_orm::sqlite_bind_int(si, 17, ss);
        let _ = kboot_orm::sqlite_bind_text(si, 18, rmode);
        let _ = kboot_orm::sqlite_bind_int(si, 19, runtil);
        let _ = kboot_orm::sqlite_bind_int(si, 20, if lhold { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_int(si, 21, if seq > 0 { seq } else { 1 });
        let _ = kboot_orm::sqlite_bind_int(si, 22, now_m);
        let _ = kboot_orm::sqlite_bind_int(si, 23, now_m);
        let rc_ins = kboot_orm::sqlite_step(si);
        kboot_orm::sqlite_finalize(si);
        if rc_ins == kboot_orm::SQLITE_DONE {
            let d_bytes = sz - old_sz;
            let d_cnt: i64 = if had_row { 0 } else { 1 };
            let sb, eb = kboot_orm::db_prepare(db,
                "UPDATE kfs_buckets SET used_bytes = MAX(0, used_bytes + ?), object_count = MAX(0, object_count + ?) WHERE name = ?");
            if !kboot_ddd::is_err(eb) {
                let _ = kboot_orm::sqlite_bind_int(sb, 1, d_bytes);
                let _ = kboot_orm::sqlite_bind_int(sb, 2, d_cnt);
                let _ = kboot_orm::sqlite_bind_text(sb, 3, bkt);
                let _ = kboot_orm::sqlite_step(sb);
                kboot_orm::sqlite_finalize(sb);
            }
        }
        return;
    }
    if op_kind == "DELETE_OBJECT_META" {
        let bkt, ok1 = json::as_string(json::member(doc, "bucket"));
        let key, ok2 = json::as_string(json::member(doc, "key"));
        let vid, _ = json::as_string(json::member(doc, "version_id"));
        let is_dm, _ = json::as_bool(json::member(doc, "delete_marker"));
        if !(ok1 && ok2) { return; }
        let now_m = kboot_ddd::now_ms();
        if is_dm && vid.len > 0 {
            let su, eu = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0, updated_at_ms = ? WHERE bucket = ? AND obj_key = ? AND is_latest = 1");
            if !kboot_ddd::is_err(eu) {
                let _ = kboot_orm::sqlite_bind_int(su, 1, now_m);
                let _ = kboot_orm::sqlite_bind_text(su, 2, bkt);
                let _ = kboot_orm::sqlite_bind_text(su, 3, key);
                let _ = kboot_orm::sqlite_step(su);
                kboot_orm::sqlite_finalize(su);
            }
            let si, ei = kboot_orm::db_prepare(db,
                "INSERT OR REPLACE INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 1, '', 0, 0, '', '', '', '', '{}', 'NONE', '', '', 1, 0, 0, '', 0, 0, 0, 1, ?, ?)");
            if !kboot_ddd::is_err(ei) {
                var dmid: u8[>..] = []; format(dmid, "dm-", vid);
                let _ = kboot_orm::sqlite_bind_text(si, 1, dmid[..]);
                let _ = kboot_orm::sqlite_bind_text(si, 2, bkt);
                let _ = kboot_orm::sqlite_bind_text(si, 3, key);
                let _ = kboot_orm::sqlite_bind_text(si, 4, vid);
                let _ = kboot_orm::sqlite_bind_int(si, 5, now_m);
                let _ = kboot_orm::sqlite_bind_int(si, 6, now_m);
                let _ = kboot_orm::sqlite_step(si);
                kboot_orm::sqlite_finalize(si);
            }
            return;
        }
        var del_bytes: i64 = 0;
        var del_cnt: i64 = 0;
        if vid.len > 0 {
            let sq, eq = kboot_orm::db_prepare(db,
                "SELECT size_bytes, is_delete_marker FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND version_id = ?");
            if !kboot_ddd::is_err(eq) {
                let _ = kboot_orm::sqlite_bind_text(sq, 1, bkt);
                let _ = kboot_orm::sqlite_bind_text(sq, 2, key);
                let _ = kboot_orm::sqlite_bind_text(sq, 3, vid);
                if kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW && kboot_orm::sqlite_col_int(sq, 1) == 0 {
                    del_bytes = kboot_orm::sqlite_col_int(sq, 0);
                    del_cnt = 1;
                }
                kboot_orm::sqlite_finalize(sq);
            }
            let sd, ed = kboot_orm::db_prepare(db, "DELETE FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND version_id = ?");
            if !kboot_ddd::is_err(ed) {
                let _ = kboot_orm::sqlite_bind_text(sd, 1, bkt);
                let _ = kboot_orm::sqlite_bind_text(sd, 2, key);
                let _ = kboot_orm::sqlite_bind_text(sd, 3, vid);
                let _ = kboot_orm::sqlite_step(sd);
                kboot_orm::sqlite_finalize(sd);
            }
            let sp, ep = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_parts WHERE bucket = ? AND obj_key = ? AND version_id = ?");
            if !kboot_ddd::is_err(ep) { let _ = kboot_orm::sqlite_bind_text(sp, 1, bkt); let _ = kboot_orm::sqlite_bind_text(sp, 2, key); let _ = kboot_orm::sqlite_bind_text(sp, 3, vid); let _ = kboot_orm::sqlite_step(sp); kboot_orm::sqlite_finalize(sp); }
            let st, et = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ? AND obj_key = ? AND version_id = ?");
            if !kboot_ddd::is_err(et) { let _ = kboot_orm::sqlite_bind_text(st, 1, bkt); let _ = kboot_orm::sqlite_bind_text(st, 2, key); let _ = kboot_orm::sqlite_bind_text(st, 3, vid); let _ = kboot_orm::sqlite_step(st); kboot_orm::sqlite_finalize(st); }
            let sx, ex = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_ext WHERE bucket = ? AND obj_key = ? AND version_id = ?");
            if !kboot_ddd::is_err(ex) { let _ = kboot_orm::sqlite_bind_text(sx, 1, bkt); let _ = kboot_orm::sqlite_bind_text(sx, 2, key); let _ = kboot_orm::sqlite_bind_text(sx, 3, vid); let _ = kboot_orm::sqlite_step(sx); kboot_orm::sqlite_finalize(sx); }
            // Promote newest remaining version if needed
            let spm, epm = kboot_orm::db_prepare(db,
                "UPDATE kfs_objects SET is_latest = 1 WHERE id = (SELECT id FROM kfs_objects WHERE bucket = ? AND obj_key = ? ORDER BY seq DESC, created_at_ms DESC LIMIT 1) AND NOT EXISTS (SELECT 1 FROM kfs_objects WHERE bucket = ? AND obj_key = ? AND is_latest = 1)");
            if !kboot_ddd::is_err(epm) {
                let _ = kboot_orm::sqlite_bind_text(spm, 1, bkt);
                let _ = kboot_orm::sqlite_bind_text(spm, 2, key);
                let _ = kboot_orm::sqlite_bind_text(spm, 3, bkt);
                let _ = kboot_orm::sqlite_bind_text(spm, 4, key);
                let _ = kboot_orm::sqlite_step(spm);
                kboot_orm::sqlite_finalize(spm);
            }
        } else {
            let sq, eq = kboot_orm::db_prepare(db,
                "SELECT COALESCE(SUM(CASE WHEN is_delete_marker = 0 THEN size_bytes ELSE 0 END), 0), COALESCE(SUM(CASE WHEN is_delete_marker = 0 THEN 1 ELSE 0 END), 0) FROM kfs_objects WHERE bucket = ? AND obj_key = ?");
            if !kboot_ddd::is_err(eq) {
                let _ = kboot_orm::sqlite_bind_text(sq, 1, bkt);
                let _ = kboot_orm::sqlite_bind_text(sq, 2, key);
                if kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW {
                    del_bytes = kboot_orm::sqlite_col_int(sq, 0);
                    del_cnt = kboot_orm::sqlite_col_int(sq, 1);
                }
                kboot_orm::sqlite_finalize(sq);
            }
            let sd, ed = kboot_orm::db_prepare(db, "DELETE FROM kfs_objects WHERE bucket = ? AND obj_key = ?");
            if !kboot_ddd::is_err(ed) { let _ = kboot_orm::sqlite_bind_text(sd, 1, bkt); let _ = kboot_orm::sqlite_bind_text(sd, 2, key); let _ = kboot_orm::sqlite_step(sd); kboot_orm::sqlite_finalize(sd); }
            let sp, ep = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_parts WHERE bucket = ? AND obj_key = ?");
            if !kboot_ddd::is_err(ep) { let _ = kboot_orm::sqlite_bind_text(sp, 1, bkt); let _ = kboot_orm::sqlite_bind_text(sp, 2, key); let _ = kboot_orm::sqlite_step(sp); kboot_orm::sqlite_finalize(sp); }
            let st, et = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_tags WHERE bucket = ? AND obj_key = ?");
            if !kboot_ddd::is_err(et) { let _ = kboot_orm::sqlite_bind_text(st, 1, bkt); let _ = kboot_orm::sqlite_bind_text(st, 2, key); let _ = kboot_orm::sqlite_step(st); kboot_orm::sqlite_finalize(st); }
            let sx, ex = kboot_orm::db_prepare(db, "DELETE FROM kfs_object_ext WHERE bucket = ? AND obj_key = ?");
            if !kboot_ddd::is_err(ex) { let _ = kboot_orm::sqlite_bind_text(sx, 1, bkt); let _ = kboot_orm::sqlite_bind_text(sx, 2, key); let _ = kboot_orm::sqlite_step(sx); kboot_orm::sqlite_finalize(sx); }
        }
        if del_cnt > 0 {
            let sb, eb = kboot_orm::db_prepare(db,
                "UPDATE kfs_buckets SET used_bytes = MAX(0, used_bytes - ?), object_count = MAX(0, object_count - ?) WHERE name = ?");
            if !kboot_ddd::is_err(eb) {
                let _ = kboot_orm::sqlite_bind_int(sb, 1, del_bytes);
                let _ = kboot_orm::sqlite_bind_int(sb, 2, del_cnt);
                let _ = kboot_orm::sqlite_bind_text(sb, 3, bkt);
                let _ = kboot_orm::sqlite_step(sb);
                kboot_orm::sqlite_finalize(sb);
            }
        }
        return;
    }
    if op_kind == "CREATE_USER" {
        let ak, ok1 = json::as_string(json::member(doc, "access_key"));
        let sk, ok2 = json::as_string(json::member(doc, "secret_key"));
        let rl, _ = json::as_string(json::member(doc, "role"));
        let pol, _ = json::as_string(json::member(doc, "policy_json"));
        if ok1 && ok2 {
            let _ = admin_service::cmd_create_iam_user(db, ak, sk, rl, pol);
        }
        return;
    }
    if op_kind == "PUT_QUOTA" {
        let bkt, ok1 = json::as_string(json::member(doc, "bucket"));
        let qb, ok2 = json::as_i64(json::member(doc, "hard_quota_bytes"));
        if ok1 && ok2 {
            let _ = bucket_service::cmd_put_bucket_quota(db, bkt, qb, corr);
        }
        return;
    }
}

// Replay entries one-by-one into dynamic buffers so payloads > 2047B are never clipped
fn apply_committed_entries(db: const kboot_orm::Db&, commit_idx: i64, last_applied: i64&) {
    while last_applied < commit_idx {
        let stmt, err = kboot_orm::db_prepare(db,
            "SELECT log_index, op_kind, payload_json FROM kfs_raft_log WHERE log_index > ? AND log_index <= ? ORDER BY log_index ASC LIMIT 1");
        if kboot_ddd::is_err(err) { return; }
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, last_applied);
        let _ = kboot_orm::sqlite_bind_int(stmt, 2, commit_idx);
        var has_row = false;
        var row_idx: i64 = 0;
        var op: u8[>..] = [];
        var pl: u8[>..] = [];
        if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
            has_row = true;
            row_idx = kboot_orm::sqlite_col_int(stmt, 0);
            bucket_service::col_str(stmt, 1, op);
            bucket_service::col_str(stmt, 2, pl);
        }
        kboot_orm::sqlite_finalize(stmt);
        if !has_row || row_idx <= last_applied { break; }
        apply_one_entry(db, op[..], pl[..]);
        last_applied = row_idx;
    }
}

// ---------------------------------------------------------------------------
// Inbound Raft RPC Handlers (`/kfs/raft/v1/vote`, `/append`, `/status`)
// ---------------------------------------------------------------------------

fn handle_request_vote(db: const kboot_orm::Db&, state: RaftNodeState&,
                       req_json: const u8[:], resp_out: u8[>..]&) {
    resp_out.clear();
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(req_json, nodes, jbuf);
    if jerr.len > 0 || !doc { resp_out.append("{\"term\":0,\"vote_granted\":false}"); return; }

    let req_term, _ = json::as_i64(json::member(doc, "term"));
    let cand_id, _ = json::as_string(json::member(doc, "candidate_id"));
    let cand_last_idx, _ = json::as_i64(json::member(doc, "last_log_index"));
    let cand_last_term, _ = json::as_i64(json::member(doc, "last_log_term"));

    if kboot_ddd::is_err(kboot_orm::db_begin(db)) {
        resp_out.append("{\"term\":0,\"vote_granted\":false}");
        return;
    }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);

    var term_bumped = false;
    if req_term > cur_term {
        cur_term = req_term;
        voted_for = "";
        term_bumped = true;
    }

    var my_last_idx: i64 = 0; var my_last_term: i64 = 0;
    log_last_info(db, my_last_idx, my_last_term);

    var grant = raft_ctx::spec_raft_can_grant_vote(
        cur_term, voted_for[..], req_term, cand_id,
        cand_last_term, cand_last_idx, my_last_term, my_last_idx
    );
    if grant {
        voted_for = kboot_ddd::clip(cand_id, 63);
    }
    if term_bumped || grant {
        if !save_raft_meta(db, cur_term, voted_for[..], cidx, app) ||
           kboot_ddd::is_err(bucket_service::db_commit_or_rollback(db)) {
            let _ = kboot_orm::db_rollback(db);
            format(resp_out, "{\"term\":", cur_term, ",\"vote_granted\":false}");
            return;
        }
    } else {
        let _ = bucket_service::db_commit_or_rollback(db);
    }
    if term_bumped {
        state.role = raft_ctx::ROLE_FOLLOWER;
        state.leader_id = "";
        state.leader_endpoint = "";
    }
    if grant {
        state.last_heartbeat_ms = kboot_ddd::now_ms();
    }
    format(resp_out, "{\"term\":", cur_term, ",\"vote_granted\":", if grant { "true" } else { "false" }, "}");
}

fn handle_append_entries(db: const kboot_orm::Db&, state: RaftNodeState&,
                         req_json: const u8[:], resp_out: u8[>..]&) {
    resp_out.clear();
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(req_json, nodes, jbuf);
    if jerr.len > 0 || !doc { resp_out.append("{\"term\":0,\"success\":false,\"match_index\":0}"); return; }

    let req_term, _ = json::as_i64(json::member(doc, "term"));
    let lid, _ = json::as_string(json::member(doc, "leader_id"));
    let lep, _ = json::as_string(json::member(doc, "leader_endpoint"));
    let prev_idx, _ = json::as_i64(json::member(doc, "prev_log_index"));
    let prev_term, _ = json::as_i64(json::member(doc, "prev_log_term"));
    let lcommit, _ = json::as_i64(json::member(doc, "leader_commit"));

    if kboot_ddd::is_err(kboot_orm::db_begin(db)) {
        resp_out.append("{\"term\":0,\"success\":false,\"match_index\":0}");
        return;
    }

    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);

    var local_last_idx: i64 = 0; var local_last_term: i64 = 0;
    log_last_info(db, local_last_idx, local_last_term);
    let term_at_prev = log_term_at(db, prev_idx);

    if req_term < cur_term {
        let _ = kboot_orm::db_rollback(db);
        format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
        return;
    }
    if req_term > cur_term {
        cur_term = req_term;
        voted_for = "";
    }

    if !raft_ctx::spec_raft_append_entries_ok(cur_term, req_term, prev_idx, prev_term, local_last_idx, term_at_prev) {
        let _ = save_raft_meta(db, cur_term, voted_for[..], cidx, app);
        let _ = bucket_service::db_commit_or_rollback(db);
        state.role = raft_ctx::ROLE_FOLLOWER;
        state.leader_id = kboot_ddd::clip(lid, 63);
        state.leader_endpoint = kboot_ddd::clip(lep, 255);
        state.last_heartbeat_ms = kboot_ddd::now_ms();
        format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
        return;
    }

    // Append/overwrite entries cleanly per Raft Figure 2 Rules 3 & 4
    var last_new_idx: i64 = prev_idx;
    var expected_idx: i64 = prev_idx + 1;
    let ents = json::member(doc, "entries");
    if ents && ents.first {
        var cur = ents.first;
        while cur {
            let eidx, ok1 = json::as_i64(json::member(cur, "index"));
            let eterm, ok2 = json::as_i64(json::member(cur, "term"));
            let eop, _ = json::as_string(json::member(cur, "op_kind"));
            let epl, _ = json::as_string(json::member(cur, "payload_json"));
            if !(ok1 && ok2 && eidx == expected_idx && eidx > 0 && eterm > 0) {
                let _ = kboot_orm::db_rollback(db);
                format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
                return;
            }
            let existing_t = log_term_at(db, eidx);
            if existing_t != 0 && existing_t != eterm {
                let st, et = kboot_orm::db_prepare(db, "DELETE FROM kfs_raft_log WHERE log_index >= ?");
                if kboot_ddd::is_err(et) {
                    let _ = kboot_orm::db_rollback(db);
                    format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
                    return;
                }
                let _ = kboot_orm::sqlite_bind_int(st, 1, eidx);
                let rc_del = kboot_orm::sqlite_step(st);
                kboot_orm::sqlite_finalize(st);
                if rc_del != kboot_orm::SQLITE_DONE {
                    let _ = kboot_orm::db_rollback(db);
                    format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
                    return;
                }
                local_last_idx = eidx - 1;
            }
            if existing_t != eterm {
                let si, ei = kboot_orm::db_prepare(db,
                    "INSERT OR REPLACE INTO kfs_raft_log (log_index, term, op_kind, payload_json) VALUES (?, ?, ?, ?)");
                if kboot_ddd::is_err(ei) {
                    let _ = kboot_orm::db_rollback(db);
                    format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
                    return;
                }
                let _ = kboot_orm::sqlite_bind_int(si, 1, eidx);
                let _ = kboot_orm::sqlite_bind_int(si, 2, eterm);
                let _ = kboot_orm::sqlite_bind_text(si, 3, eop);
                let _ = kboot_orm::sqlite_bind_text(si, 4, epl);
                let rc_ins = kboot_orm::sqlite_step(si);
                kboot_orm::sqlite_finalize(si);
                if rc_ins != kboot_orm::SQLITE_DONE {
                    let _ = kboot_orm::db_rollback(db);
                    format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
                    return;
                }
            }
            if eidx > local_last_idx { local_last_idx = eidx; }
            last_new_idx = eidx;
            expected_idx += 1;
            cur .= cur.next;
        }
    }

    // Raft Figure 2 Rule 5: commitIndex = min(leaderCommit, index of last new entry)
    if lcommit > cidx {
        let new_c = if lcommit < last_new_idx { lcommit } else { last_new_idx };
        if new_c > cidx {
            cidx = new_c;
        }
    }
    if !save_raft_meta(db, cur_term, voted_for[..], cidx, app) ||
       kboot_ddd::is_err(bucket_service::db_commit_or_rollback(db)) {
        let _ = kboot_orm::db_rollback(db);
        format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
        return;
    }

    // Valid leader heartbeat/append persisted -> refresh follower lease & apply committed entries outside tx
    state.role = raft_ctx::ROLE_FOLLOWER;
    state.leader_id = kboot_ddd::clip(lid, 63);
    state.leader_endpoint = kboot_ddd::clip(lep, 255);
    state.last_heartbeat_ms = kboot_ddd::now_ms();

    if cidx > app {
        apply_committed_entries(db, cidx, app);
        let _ = save_raft_meta(db, cur_term, voted_for[..], cidx, app);
    }
    format(resp_out, "{\"term\":", cur_term, ",\"success\":true,\"match_index\":", last_new_idx, "}");
}

fn qry_raft_status_json(db: const kboot_orm::Db&, state: const RaftNodeState&, out: u8[>..]&) {
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);
    out.append("{\"enabled\":"); out.append(if state.enabled { "true" } else { "false" });
    out.append(",\"node_id\":"); json::format_string(out, state.node_id[..]);
    out.append(",\"role\":"); json::format_string(out, role_name(state.role));
    out.append(",\"term\":"); format(out, cur_term);
    out.append(",\"leader_id\":"); json::format_string(out, state.leader_id[..]);
    out.append(",\"leader_endpoint\":"); json::format_string(out, state.leader_endpoint[..]);
    out.append(",\"commit_index\":"); format(out, cidx);
    out.append(",\"last_applied\":"); format(out, app);
    out.append(",\"last_log_index\":"); format(out, lidx);
    out.append(",\"cluster_size\":"); format(out, state.total_nodes);
    out.push('}');
}

// ---------------------------------------------------------------------------
// Outbound Raft Leader Replication & Election Tick
// ---------------------------------------------------------------------------

fn raft_post_peer(peer_ep: const u8[:], rpc_path: const u8[:], cluster_secret: const u8[:],
                  body: const u8[:], resp_out: u8[>..]&) -> i32 {
    var url: u8[>..] = [];
    format(url, peer_ep, rpc_path);
    var sig: u8[>..] = [];
    peer_rpc::sign_cluster_auth(cluster_secret, "POST", rpc_path, body, sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "Content-Type: application/json\r\nX-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    return peer_rpc::http_call("POST", url[..], hdrs[..], body, 800, resp_out);
}

async fn raft_post_peer_async(peer_ep: const u8[:], rpc_path: const u8[:], cluster_secret: const u8[:],
                              body: const u8[:], resp_out: u8[>..]&) -> i32 {
    var url: u8[>..] = [];
    format(url, peer_ep, rpc_path);
    var sig: u8[>..] = [];
    peer_rpc::sign_cluster_auth(cluster_secret, "POST", rpc_path, body, sig);
    var hdrs: u8[>..] = [];
    format(hdrs, "Content-Type: application/json\r\nX-Kfs-Cluster-Auth: ", sig[..], "\r\n");
    var tmp: u8[>..] = [];
    let st = await peer_rpc::http_call_async("POST", url[..], hdrs[..], body, 800, tmp);
    resp_out.clear();
    resp_out.append(tmp[..]);
    return st;
}

fn build_append_req(db: const kboot_orm::Db&, state: const RaftNodeState&, pi: i64,
                    cur_term: i64, cidx: i64, lidx: i64, req_out: u8[>..]&) -> i64 {
    req_out.clear();
    let next_i = if state.peers[pi].next_index < 1 { 1 } else { state.peers[pi].next_index };
    let prev_i = next_i - 1;
    let prev_t = log_term_at(db, prev_i);

    req_out.append("{\"term\":"); format(req_out, cur_term);
    req_out.append(",\"leader_id\":"); json::format_string(req_out, state.node_id[..]);
    req_out.append(",\"leader_endpoint\":"); json::format_string(req_out, state.self_endpoint[..]);
    req_out.append(",\"prev_log_index\":"); format(req_out, prev_i);
    req_out.append(",\"prev_log_term\":"); format(req_out, prev_t);
    req_out.append(",\"leader_commit\":"); format(req_out, cidx);
    req_out.append(",\"entries\":[");

    var sent_cnt: i64 = 0;
    var max_sent: i64 = prev_i;
    if next_i <= lidx {
        let sq, eq = kboot_orm::db_prepare(db,
            "SELECT log_index, term, op_kind, payload_json FROM kfs_raft_log WHERE log_index >= ? ORDER BY log_index ASC LIMIT 16");
        if !kboot_ddd::is_err(eq) {
            let _ = kboot_orm::sqlite_bind_int(sq, 1, next_i);
            while kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW {
                if sent_cnt > 0 { req_out.push(','); }
                let eidx = kboot_orm::sqlite_col_int(sq, 0);
                let et = kboot_orm::sqlite_col_int(sq, 1);
                var eop: u8[>..] = []; bucket_service::col_str(sq, 2, eop);
                var epl: u8[>..] = []; bucket_service::col_str(sq, 3, epl);
                req_out.append("{\"index\":"); format(req_out, eidx);
                req_out.append(",\"term\":"); format(req_out, et);
                req_out.append(",\"op_kind\":"); json::format_string(req_out, eop[..]);
                req_out.append(",\"payload_json\":"); json::format_string(req_out, epl[..]);
                req_out.push('}');
                sent_cnt += 1;
                max_sent = eidx;
            }
            kboot_orm::sqlite_finalize(sq);
        }
    }
    req_out.append("]}");
    return max_sent;
}

// Returns false if leader stepped down due to higher term.
fn process_append_resp(db: const kboot_orm::Db&, state: RaftNodeState&, pi: i64,
                       max_sent: i64, cur_term: i64&, cidx: i64, app: i64, resp: const u8[:]) -> bool {
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(resp, nodes, jbuf);
    if jerr.len > 0 || !doc { return true; }
    let rterm, _ = json::as_i64(json::member(doc, "term"));
    if rterm > cur_term {
        cur_term = rterm;
        state.role = raft_ctx::ROLE_FOLLOWER;
        state.leader_id = "";
        state.leader_endpoint = "";
        state.last_heartbeat_ms = kboot_ddd::now_ms();
        let _ = save_raft_meta(db, cur_term, "", cidx, app);
        return false;
    }
    let ok, _ = json::as_bool(json::member(doc, "success"));
    let rmatch, has_m = json::as_i64(json::member(doc, "match_index"));
    if ok {
        let new_m = if has_m && rmatch >= 0 && rmatch < max_sent { rmatch } else { max_sent };
        if new_m > state.peers[pi].match_index {
            state.peers[pi].match_index = new_m;
        }
        state.peers[pi].next_index = state.peers[pi].match_index + 1;
    } else if state.peers[pi].next_index > 1 {
        // Fast backtrack using follower's reported log length when smaller than next_index
        if has_m && rmatch >= 0 && rmatch + 1 < state.peers[pi].next_index {
            state.peers[pi].next_index = rmatch + 1;
        } else {
            state.peers[pi].next_index -= 1;
        }
    }
    return true;
}

fn advance_leader_commit(db: const kboot_orm::Db&, state: const RaftNodeState&,
                         cur_term: i64, voted_for: const u8[:], cidx: i64&, app: i64&) {
    // O(uncommitted entries) Figure 2 & Figure 8 safe majority commit rule
    let q = raft_ctx::raft_quorum(state.total_nodes);
    var new_c: i64 = cidx;
    let slt, elt = kboot_orm::db_prepare(db,
        "SELECT log_index, term FROM kfs_raft_log WHERE log_index > ? ORDER BY log_index DESC");
    if !kboot_ddd::is_err(elt) {
        let _ = kboot_orm::sqlite_bind_int(slt, 1, cidx);
        while kboot_orm::sqlite_step(slt) == kboot_orm::SQLITE_ROW {
            let n = kboot_orm::sqlite_col_int(slt, 0);
            let term_n = kboot_orm::sqlite_col_int(slt, 1);
            if term_n == cur_term {
                var acks: i64 = 1;
                for pi in state.peer_count {
                    if state.peers[pi].match_index >= n { acks += 1; }
                }
                if acks >= q {
                    new_c = n;
                    break;
                }
            }
        }
        kboot_orm::sqlite_finalize(slt);
    }
    if new_c > cidx {
        cidx = new_c;
        let _ = save_raft_meta(db, cur_term, voted_for, cidx, app);
        if cidx > app {
            apply_committed_entries(db, cidx, app);
            let _ = save_raft_meta(db, cur_term, voted_for, cidx, app);
        }
    }
}

fn leader_replicate_all(db: const kboot_orm::Db&, state: RaftNodeState&, cluster_secret: const u8[:]) {
    if state.role != raft_ctx::ROLE_LEADER { return; }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);

    for pi in state.peer_count {
        var req: u8[>..] = [];
        let max_sent = build_append_req(db, state, pi, cur_term, cidx, lidx, req);
        var resp: u8[>..] = [];
        let st = raft_post_peer(state.peers[pi].endpoint[..], "/kfs/raft/v1/append", cluster_secret, req[..], resp);
        if st != 200 { continue; }
        if !process_append_resp(db, state, pi, max_sent, cur_term, cidx, app, resp[..]) {
            return;
        }
    }
    advance_leader_commit(db, state, cur_term, voted_for[..], cidx, app);
}

// Async-friendly step helpers so `cli.k::raft_bg_task` holds no mutable borrow across `await`!
fn raft_begin_election(db: const kboot_orm::Db&, state: RaftNodeState&,
                       term_out: i64&, lidx_out: i64&, req_out: u8[>..]&) -> bool {
    req_out.clear();
    if !state.enabled || state.role == raft_ctx::ROLE_LEADER { return false; }
    let now_m = kboot_ddd::now_ms();
    if now_m - state.last_heartbeat_ms < state.election_timeout_ms { return false; }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    cur_term += 1;
    state.role = raft_ctx::ROLE_CANDIDATE;
    if !save_raft_meta(db, cur_term, state.node_id[..], cidx, app) { return false; }
    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);
    term_out = cur_term;
    lidx_out = lidx;
    req_out.append("{\"term\":"); format(req_out, cur_term);
    req_out.append(",\"candidate_id\":"); json::format_string(req_out, state.node_id[..]);
    req_out.append(",\"last_log_index\":"); format(req_out, lidx);
    req_out.append(",\"last_log_term\":"); format(req_out, lterm);
    req_out.push('}');
    return true;
}

// Returns: 1 = vote granted, 0 = not granted, -1 = stepped down due to higher term.
fn raft_apply_vote_resp(db: const kboot_orm::Db&, state: RaftNodeState&,
                        cur_term: i64, resp: const u8[:]) -> i32 {
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(resp, nodes, jbuf);
    if jerr.len > 0 || !doc { return 0; }
    let rterm, _ = json::as_i64(json::member(doc, "term"));
    if rterm > cur_term {
        var t0: i64 = 0; var vf0: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
        load_raft_meta(db, t0, vf0, cidx, app);
        state.role = raft_ctx::ROLE_FOLLOWER;
        state.last_heartbeat_ms = kboot_ddd::now_ms();
        let _ = save_raft_meta(db, rterm, "", cidx, app);
        return -1;
    }
    let granted, _ = json::as_bool(json::member(doc, "vote_granted"));
    return if granted { 1 } else { 0 };
}

fn raft_finish_election(state: RaftNodeState&, lidx: i64, votes: i64) -> bool {
    if state.role == raft_ctx::ROLE_CANDIDATE && votes >= raft_ctx::raft_quorum(state.total_nodes) {
        state.role = raft_ctx::ROLE_LEADER;
        state.leader_id = state.node_id;
        state.leader_endpoint = state.self_endpoint;
        for pi in state.peer_count {
            state.peers[pi].next_index = lidx + 1;
            state.peers[pi].match_index = 0;
        }
        return true;
    }
    if state.role == raft_ctx::ROLE_CANDIDATE {
        state.last_heartbeat_ms = kboot_ddd::now_ms();
        randomize_election_timeout(state);
    }
    return false;
}

// Leader appends a metadata mutation to the Raft log and replicates to majority quorum.
// Returns true iff the entry was durably committed by a majority quorum (or single-node cluster).
fn raft_propose(db: const kboot_orm::Db&, state: RaftNodeState&, cluster_secret: const u8[:],
                op_kind: const u8[:], payload_json: const u8[:]) -> bool {
    if !state.enabled || state.role != raft_ctx::ROLE_LEADER { return false; }
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);
    let new_idx = lidx + 1;

    let si, ei = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_raft_log (log_index, term, op_kind, payload_json) VALUES (?, ?, ?, ?)");
    if kboot_ddd::is_err(ei) { let _ = kboot_orm::db_rollback(db); return false; }
    let _ = kboot_orm::sqlite_bind_int(si, 1, new_idx);
    let _ = kboot_orm::sqlite_bind_int(si, 2, cur_term);
    let _ = kboot_orm::sqlite_bind_text(si, 3, op_kind);
    let _ = kboot_orm::sqlite_bind_text(si, 4, payload_json);
    let rc_ins = kboot_orm::sqlite_step(si);
    kboot_orm::sqlite_finalize(si);
    if rc_ins != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return false;
    }

    if state.total_nodes == 1 {
        if !save_raft_meta(db, cur_term, voted_for[..], new_idx, new_idx) ||
           kboot_ddd::is_err(bucket_service::db_commit_or_rollback(db)) {
            let _ = kboot_orm::db_rollback(db);
            return false;
        }
        return true;
    }
    if kboot_ddd::is_err(bucket_service::db_commit_or_rollback(db)) { return false; }
    leader_replicate_all(db, state, cluster_secret);
    var post_t: i64 = 0; var post_vf: u8[..63] = ""; var post_c: i64 = 0; var post_a: i64 = 0;
    load_raft_meta(db, post_t, post_vf, post_c, post_a);
    return post_c >= new_idx;
}

// Periodic background tick (sync version for unit tests)
fn raft_tick(db: const kboot_orm::Db&, state: RaftNodeState&, cluster_secret: const u8[:]) {
    if !state.enabled { return; }
    if state.role == raft_ctx::ROLE_LEADER {
        leader_replicate_all(db, state, cluster_secret);
        return;
    }
    var cur_term: i64 = 0; var lidx: i64 = 0; var req: u8[>..] = [];
    if !raft_begin_election(db, state, cur_term, lidx, req) { return; }
    var votes: i64 = 1;
    for pi in state.peer_count {
        var resp: u8[>..] = [];
        let st = raft_post_peer(state.peers[pi].endpoint[..], "/kfs/raft/v1/vote", cluster_secret, req[..], resp);
        if st != 200 { continue; }
        let vr = raft_apply_vote_resp(db, state, cur_term, resp[..]);
        if vr < 0 { return; }
        if vr > 0 { votes += 1; }
    }
    if raft_finish_election(state, lidx, votes) {
        leader_replicate_all(db, state, cluster_secret);
    }
}
