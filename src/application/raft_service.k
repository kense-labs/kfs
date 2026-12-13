// Application Layer: Pure-K Raft Distributed Metadata Consensus Engine
// Persists term, voted_for, commit_index, last_applied, and replicated log in SQLite WAL (`kfs_raft_meta`, `kfs_raft_log`).
// Anchored in RaftMetadataConsensus.tla (`ElectionSafety`, `LogMatching`, `LeaderCompleteness`, `StateMachineSafety`).

namespace raft_service;

import std;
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

// Parse `--raft-peers node1=http://ip1:9000,node2=http://ip2:9000,node3=http://ip3:9000`
fn init_node_state(node_id: const u8[:], peers_csv: const u8[:], state: RaftNodeState&) {
    state = RaftNodeState { .. };
    if node_id.len == 0 || peers_csv.len == 0 { return; }
    state.enabled = true;
    state.node_id = kboot_ddd::clip(node_id, 63);
    state.role = raft_ctx::ROLE_FOLLOWER;
    state.last_heartbeat_ms = kboot_ddd::now_ms();

    // Deterministic per-node election timeout jitter (1100..1900ms) to avoid split-vote livelock
    var h: i64 = 5381;
    for c in node_id { h = ((h << 5) + h) ^ c; }
    if h < 0 { h = -h; }
    state.election_timeout_ms = 1100 + (h % 800);

    var pos: i64 = 0;
    var total: i64 = 0;
    while pos < peers_csv.len {
        let cm = find(peers_csv[pos..], ",");
        let end = if cm < 0 { peers_csv.len } else { pos + cm };
        let item = trim(peers_csv[pos..end]);
        let eq = find(item, "=");
        if eq > 0 && eq + 1 < item.len {
            let pid = trim(item[..eq]);
            let ep = trim(item[eq + 1..]);
            total += 1;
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
    state.total_nodes = if total > 0 { total } else { 1 };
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
                  commit_idx: i64, last_applied: i64) {
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE kfs_raft_meta SET current_term = ?, voted_for = ?, commit_index = ?, last_applied = ? WHERE id = 1");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, term);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, voted_for);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, commit_idx);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, last_applied);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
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
        let seq, _ = json::as_i64(json::member(doc, "seq"));
        if !(ok1 && ok2) { return; }
        let su, _ = kboot_orm::db_prepare(db, "UPDATE kfs_objects SET is_latest = 0 WHERE bucket = ? AND obj_key = ? AND version_id != ?");
        let _ = kboot_orm::sqlite_bind_text(su, 1, bkt);
        let _ = kboot_orm::sqlite_bind_text(su, 2, key);
        let _ = kboot_orm::sqlite_bind_text(su, 3, if vid.len > 0 { vid } else { "null" });
        let _ = kboot_orm::sqlite_step(su);
        kboot_orm::sqlite_finalize(su);

        let now_m = kboot_ddd::now_ms();
        let si, ei = kboot_orm::db_prepare(db,
            "INSERT OR REPLACE INTO kfs_objects (id, bucket, obj_key, version_id, is_latest, is_delete_marker, content_id, size_bytes, stored_len, etag, sha256_hex, crc32c_hex, content_type, user_meta_json, sse_mode, sse_key_id, ssec_key_md5, erasure_k, erasure_m, shard_size, retention_mode, retain_until_sec, legal_hold, seq, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, '', ?, ?, ?, '', 0, 0, ?, 1, ?, ?)");
        if kboot_ddd::is_err(ei) { return; }
        let _ = kboot_orm::sqlite_bind_text(si, 1, if id.len > 0 { id } else { cid });
        let _ = kboot_orm::sqlite_bind_text(si, 2, bkt);
        let _ = kboot_orm::sqlite_bind_text(si, 3, key);
        let _ = kboot_orm::sqlite_bind_text(si, 4, if vid.len > 0 { vid } else { "null" });
        let _ = kboot_orm::sqlite_bind_text(si, 5, cid);
        let _ = kboot_orm::sqlite_bind_int(si, 6, sz);
        let _ = kboot_orm::sqlite_bind_int(si, 7, slen);
        let _ = kboot_orm::sqlite_bind_text(si, 8, etag);
        let _ = kboot_orm::sqlite_bind_text(si, 9, sha);
        let _ = kboot_orm::sqlite_bind_text(si, 10, crc);
        let _ = kboot_orm::sqlite_bind_text(si, 11, if ct.len > 0 { ct } else { "application/octet-stream" });
        let _ = kboot_orm::sqlite_bind_text(si, 12, if sse.len > 0 { sse } else { "NONE" });
        let _ = kboot_orm::sqlite_bind_text(si, 13, sk);
        let _ = kboot_orm::sqlite_bind_int(si, 14, if ek > 0 { ek } else { 1 });
        let _ = kboot_orm::sqlite_bind_int(si, 15, em);
        let _ = kboot_orm::sqlite_bind_int(si, 16, ss);
        let _ = kboot_orm::sqlite_bind_int(si, 17, if seq > 0 { seq } else { 1 });
        let _ = kboot_orm::sqlite_bind_int(si, 18, now_m);
        let _ = kboot_orm::sqlite_bind_int(si, 19, now_m);
        let _ = kboot_orm::sqlite_step(si);
        kboot_orm::sqlite_finalize(si);
        return;
    }
    if op_kind == "DELETE_OBJECT_META" {
        let bkt, ok1 = json::as_string(json::member(doc, "bucket"));
        let key, ok2 = json::as_string(json::member(doc, "key"));
        if !(ok1 && ok2) { return; }
        let sd, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_objects WHERE bucket = ? AND obj_key = ?");
        let _ = kboot_orm::sqlite_bind_text(sd, 1, bkt);
        let _ = kboot_orm::sqlite_bind_text(sd, 2, key);
        let _ = kboot_orm::sqlite_step(sd);
        kboot_orm::sqlite_finalize(sd);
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

fn apply_committed_entries(db: const kboot_orm::Db&, commit_idx: i64, last_applied: i64&) {
    if commit_idx <= last_applied { return; }
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT log_index, op_kind, payload_json FROM kfs_raft_log WHERE log_index > ? AND log_index <= ? ORDER BY log_index ASC");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, last_applied);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, commit_idx);
    var entries: raft_ctx::RaftLogEntry[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var op: u8[>..] = []; bucket_service::col_str(stmt, 1, op);
        var pl: u8[>..] = []; bucket_service::col_str(stmt, 2, pl);
        entries.push(raft_ctx::RaftLogEntry {
            index: kboot_orm::sqlite_col_int(stmt, 0),
            op_kind: kboot_ddd::clip(op[..], 31),
            payload_json: kboot_ddd::clip(pl[..], 2047),
            ..
        });
    }
    kboot_orm::sqlite_finalize(stmt);

    for i in entries.len {
        apply_one_entry(db, entries[i].op_kind[..], entries[i].payload_json[..]);
        last_applied = entries[i].index;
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

    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);

    if req_term > cur_term {
        cur_term = req_term;
        voted_for = "";
        state.role = raft_ctx::ROLE_FOLLOWER;
        state.leader_id = "";
        state.leader_endpoint = "";
        save_raft_meta(db, cur_term, "", cidx, app);
    }

    var my_last_idx: i64 = 0; var my_last_term: i64 = 0;
    log_last_info(db, my_last_idx, my_last_term);

    let grant = raft_ctx::spec_raft_can_grant_vote(
        cur_term, voted_for[..], req_term, cand_id,
        cand_last_term, cand_last_idx, my_last_term, my_last_idx
    );
    if grant {
        state.last_heartbeat_ms = kboot_ddd::now_ms();
        save_raft_meta(db, cur_term, cand_id, cidx, app);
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

    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);

    var local_last_idx: i64 = 0; var local_last_term: i64 = 0;
    log_last_info(db, local_last_idx, local_last_term);
    let term_at_prev = log_term_at(db, prev_idx);

    if req_term > cur_term {
        cur_term = req_term;
        voted_for = "";
    }

    if req_term < cur_term {
        format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
        return;
    }

    // Valid leader heartbeat/append in current term -> step down to Follower & refresh timer
    state.role = raft_ctx::ROLE_FOLLOWER;
    state.leader_id = kboot_ddd::clip(lid, 63);
    state.leader_endpoint = kboot_ddd::clip(lep, 255);
    state.last_heartbeat_ms = kboot_ddd::now_ms();

    if !raft_ctx::spec_raft_append_entries_ok(cur_term, req_term, prev_idx, prev_term, local_last_idx, term_at_prev) {
        save_raft_meta(db, cur_term, voted_for[..], cidx, app);
        format(resp_out, "{\"term\":", cur_term, ",\"success\":false,\"match_index\":", local_last_idx, "}");
        return;
    }

    // Append/overwrite entries cleanly
    let ents = json::member(doc, "entries");
    if ents && ents.first {
        var cur = ents.first;
        while cur {
            let eidx, ok1 = json::as_i64(json::member(cur, "index"));
            let eterm, ok2 = json::as_i64(json::member(cur, "term"));
            let eop, _ = json::as_string(json::member(cur, "op_kind"));
            let epl, _ = json::as_string(json::member(cur, "payload_json"));
            if ok1 && ok2 && eidx > 0 {
                let existing_t = log_term_at(db, eidx);
                if existing_t != 0 && existing_t != eterm {
                    let st, _ = kboot_orm::db_prepare(db, "DELETE FROM kfs_raft_log WHERE log_index >= ?");
                    let _ = kboot_orm::sqlite_bind_int(st, 1, eidx);
                    let _ = kboot_orm::sqlite_step(st);
                    kboot_orm::sqlite_finalize(st);
                }
                let si, _ = kboot_orm::db_prepare(db,
                    "INSERT OR REPLACE INTO kfs_raft_log (log_index, term, op_kind, payload_json) VALUES (?, ?, ?, ?)");
                let _ = kboot_orm::sqlite_bind_int(si, 1, eidx);
                let _ = kboot_orm::sqlite_bind_int(si, 2, eterm);
                let _ = kboot_orm::sqlite_bind_text(si, 3, eop);
                let _ = kboot_orm::sqlite_bind_text(si, 4, epl);
                let _ = kboot_orm::sqlite_step(si);
                kboot_orm::sqlite_finalize(si);
                if eidx > local_last_idx { local_last_idx = eidx; }
            }
            cur .= cur.next;
        }
    }

    if lcommit > cidx {
        let new_c = if lcommit < local_last_idx { lcommit } else { local_last_idx };
        if new_c > cidx {
            cidx = new_c;
            apply_committed_entries(db, cidx, app);
        }
    }
    save_raft_meta(db, cur_term, voted_for[..], cidx, app);
    format(resp_out, "{\"term\":", cur_term, ",\"success\":true,\"match_index\":", local_last_idx, "}");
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

fn leader_replicate_all(db: const kboot_orm::Db&, state: RaftNodeState&, cluster_secret: const u8[:]) {
    if state.role != raft_ctx::ROLE_LEADER { return; }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);

    for pi in state.peer_count {
        let next_i = if state.peers[pi].next_index < 1 { 1 } else { state.peers[pi].next_index };
        let prev_i = next_i - 1;
        let prev_t = log_term_at(db, prev_i);

        var req: u8[>..] = [];
        req.append("{\"term\":"); format(req, cur_term);
        req.append(",\"leader_id\":"); json::format_string(req, state.node_id[..]);
        req.append(",\"leader_endpoint\":"); json::format_string(req, state.self_endpoint[..]);
        req.append(",\"prev_log_index\":"); format(req, prev_i);
        req.append(",\"prev_log_term\":"); format(req, prev_t);
        req.append(",\"leader_commit\":"); format(req, cidx);
        req.append(",\"entries\":[");

        var sent_cnt: i64 = 0;
        var max_sent: i64 = prev_i;
        if next_i <= lidx {
            let sq, eq = kboot_orm::db_prepare(db,
                "SELECT log_index, term, op_kind, payload_json FROM kfs_raft_log WHERE log_index >= ? ORDER BY log_index ASC LIMIT 16");
            if !kboot_ddd::is_err(eq) {
                let _ = kboot_orm::sqlite_bind_int(sq, 1, next_i);
                while kboot_orm::sqlite_step(sq) == kboot_orm::SQLITE_ROW {
                    if sent_cnt > 0 { req.push(','); }
                    let eidx = kboot_orm::sqlite_col_int(sq, 0);
                    let et = kboot_orm::sqlite_col_int(sq, 1);
                    var eop: u8[>..] = []; bucket_service::col_str(sq, 2, eop);
                    var epl: u8[>..] = []; bucket_service::col_str(sq, 3, epl);
                    req.append("{\"index\":"); format(req, eidx);
                    req.append(",\"term\":"); format(req, et);
                    req.append(",\"op_kind\":"); json::format_string(req, eop[..]);
                    req.append(",\"payload_json\":"); json::format_string(req, epl[..]);
                    req.push('}');
                    sent_cnt += 1;
                    max_sent = eidx;
                }
                kboot_orm::sqlite_finalize(sq);
            }
        }
        req.append("]}");

        var resp: u8[>..] = [];
        let st = raft_post_peer(state.peers[pi].endpoint[..], "/kfs/raft/v1/append", cluster_secret, req[..], resp);
        if st != 200 { continue; }
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(resp[..], nodes, jbuf);
        if jerr.len > 0 || !doc { continue; }
        let rterm, _ = json::as_i64(json::member(doc, "term"));
        if rterm > cur_term {
            cur_term = rterm;
            state.role = raft_ctx::ROLE_FOLLOWER;
            state.leader_id = "";
            state.leader_endpoint = "";
            state.last_heartbeat_ms = kboot_ddd::now_ms();
            save_raft_meta(db, cur_term, "", cidx, app);
            return;
        }
        let ok, _ = json::as_bool(json::member(doc, "success"));
        if ok {
            if max_sent > state.peers[pi].match_index {
                state.peers[pi].match_index = max_sent;
            }
            state.peers[pi].next_index = state.peers[pi].match_index + 1;
        } else if state.peers[pi].next_index > 1 {
            state.peers[pi].next_index -= 1;
        }
    }

    // Advance commit_index via pure Raft majority commit rule (Figure 2 & Figure 8 safe!)
    var matches: i64[>..] = [];
    for pi in state.peer_count { matches.push(state.peers[pi].match_index); }
    var terms: i64[>..] = [];
    let slt, elt = kboot_orm::db_prepare(db, "SELECT term FROM kfs_raft_log ORDER BY log_index ASC");
    if !kboot_ddd::is_err(elt) {
        while kboot_orm::sqlite_step(slt) == kboot_orm::SQLITE_ROW {
            terms.push(kboot_orm::sqlite_col_int(slt, 0));
        }
        kboot_orm::sqlite_finalize(slt);
    }
    let new_c = raft_ctx::calc_commit_index(cur_term, cidx, lidx, matches[..], terms[..], state.total_nodes);
    if new_c > cidx {
        cidx = new_c;
        app = new_c; // Leader already applied local SQLite write
        save_raft_meta(db, cur_term, voted_for[..], cidx, app);
    }
}

// Leader appends a committed metadata mutation to the Raft log and replicates to majority quorum!
fn raft_propose(db: const kboot_orm::Db&, state: RaftNodeState&, cluster_secret: const u8[:],
                op_kind: const u8[:], payload_json: const u8[:]) {
    if !state.enabled || state.role != raft_ctx::ROLE_LEADER { return; }
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);
    let new_idx = lidx + 1;

    let si, ei = kboot_orm::db_prepare(db,
        "INSERT INTO kfs_raft_log (log_index, term, op_kind, payload_json) VALUES (?, ?, ?, ?)");
    if kboot_ddd::is_err(ei) { return; }
    let _ = kboot_orm::sqlite_bind_int(si, 1, new_idx);
    let _ = kboot_orm::sqlite_bind_int(si, 2, cur_term);
    let _ = kboot_orm::sqlite_bind_text(si, 3, op_kind);
    let _ = kboot_orm::sqlite_bind_text(si, 4, payload_json);
    let _ = kboot_orm::sqlite_step(si);
    kboot_orm::sqlite_finalize(si);

    if state.total_nodes == 1 {
        save_raft_meta(db, cur_term, voted_for[..], new_idx, new_idx);
        return;
    }
    leader_replicate_all(db, state, cluster_secret);
}

// Periodic background tick (called every ~250ms by async task in cli.k)
fn raft_tick(db: const kboot_orm::Db&, state: RaftNodeState&, cluster_secret: const u8[:]) {
    if !state.enabled { return; }
    if state.role == raft_ctx::ROLE_LEADER {
        leader_replicate_all(db, state, cluster_secret);
        return;
    }
    let now_m = kboot_ddd::now_ms();
    if now_m - state.last_heartbeat_ms < state.election_timeout_ms {
        return;
    }

    // Election timeout elapsed -> start Leader Election!
    var cur_term: i64 = 0; var voted_for: u8[..63] = ""; var cidx: i64 = 0; var app: i64 = 0;
    load_raft_meta(db, cur_term, voted_for, cidx, app);
    cur_term += 1;
    state.role = raft_ctx::ROLE_CANDIDATE;
    state.last_heartbeat_ms = now_m;
    save_raft_meta(db, cur_term, state.node_id[..], cidx, app);

    var lidx: i64 = 0; var lterm: i64 = 0;
    log_last_info(db, lidx, lterm);

    var votes: i64 = 1; // Self-vote
    var req: u8[>..] = [];
    req.append("{\"term\":"); format(req, cur_term);
    req.append(",\"candidate_id\":"); json::format_string(req, state.node_id[..]);
    req.append(",\"last_log_index\":"); format(req, lidx);
    req.append(",\"last_log_term\":"); format(req, lterm);
    req.push('}');

    for pi in state.peer_count {
        var resp: u8[>..] = [];
        let st = raft_post_peer(state.peers[pi].endpoint[..], "/kfs/raft/v1/vote", cluster_secret, req[..], resp);
        if st != 200 { continue; }
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let doc, jerr = json::parse(resp[..], nodes, jbuf);
        if jerr.len > 0 || !doc { continue; }
        let rterm, _ = json::as_i64(json::member(doc, "term"));
        if rterm > cur_term {
            cur_term = rterm;
            state.role = raft_ctx::ROLE_FOLLOWER;
            save_raft_meta(db, cur_term, "", cidx, app);
            return;
        }
        let granted, _ = json::as_bool(json::member(doc, "vote_granted"));
        if granted { votes += 1; }
    }

    if votes >= raft_ctx::raft_quorum(state.total_nodes) {
        state.role = raft_ctx::ROLE_LEADER;
        state.leader_id = state.node_id;
        state.leader_endpoint = state.self_endpoint;
        for pi in state.peer_count {
            state.peers[pi].next_index = lidx + 1;
            state.peers[pi].match_index = 0;
        }
        leader_replicate_all(db, state, cluster_secret);
    }
}
