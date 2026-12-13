// Bounded Context: Enterprise Distributed Consensus & Streaming Safety
//  1. Pure-K Raft Consensus State Machine (Election Safety, Log Matching, Leader Completeness)
//  2. Pure-K Streaming Composite Multipart Byte-Range Partitioning
//  3. Pure-K Exponential-Backoff Outbox State Machine & Token-Bucket Tenant Rate Limiter
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.

namespace raft_ctx;

import std;
import kboot_ddd;

@kboot_ddd::BoundedContext("consensus", "1.0")
struct ConsensusContext {}

// ---------------------------------------------------------------------------
// 1. Raft Consensus Domain Rules (anchored in RaftMetadataConsensus.tla)
// ---------------------------------------------------------------------------

let ROLE_FOLLOWER: i64  = 0;
let ROLE_CANDIDATE: i64 = 1;
let ROLE_LEADER: i64    = 2;

struct RaftPeer {
    node_id: u8[..63] = "",
    endpoint: u8[..255] = "",
    next_index: i64 = 1,
    match_index: i64 = 0,
}

struct RaftLogEntry {
    index: i64 = 0,
    term: i64 = 0,
    op_kind: u8[..31] = "",
    payload_json: u8[..2047] = "",
}

fn raft_quorum(cluster_size: i64) -> i64 {
    if cluster_size <= 1 { return 1; }
    return (cluster_size / 2) + 1;
}

// Raft Election Safety & Log Up-to-Date Guard (Figure 2, RequestVote RPC).
// Anchored in RaftMetadataConsensus.tla (`ElectionSafety`, `LeaderCompleteness`).
@kboot_ddd::Invariant("raft_vote_guard")
fn spec_raft_can_grant_vote(cur_term: i64, voted_for: const u8[:],
                            req_term: i64, cand_id: const u8[:],
                            cand_last_term: i64, cand_last_idx: i64,
                            my_last_term: i64, my_last_idx: i64) -> bool {
    if req_term < cur_term { return false; }
    if cand_id.len == 0 { return false; }
    // If req_term == cur_term, may only vote if not yet voted or already voted for same candidate
    if req_term == cur_term && voted_for.len > 0 && voted_for != cand_id {
        return false;
    }
    // Candidate's log must be at least as up-to-date as receiver's log
    if cand_last_term < my_last_term { return false; }
    if cand_last_term == my_last_term && cand_last_idx < my_last_idx { return false; }
    return true;
}

// Raft Log Matching Guard (Figure 2, AppendEntries RPC).
// Anchored in RaftMetadataConsensus.tla (`LogMatching`).
@kboot_ddd::Invariant("raft_append_guard")
fn spec_raft_append_entries_ok(cur_term: i64, req_term: i64,
                               prev_idx: i64, prev_term: i64,
                               local_last_idx: i64, local_term_at_prev: i64) -> bool {
    if req_term < cur_term { return false; }
    if prev_idx < 0 { return false; }
    if prev_idx == 0 { return true; }
    if prev_idx > local_last_idx { return false; }
    return local_term_at_prev == prev_term;
}

// Raft Commit Advancement Rule (Figure 2, Leader):
// Only advance commit_index to N > commit_index if:
//   1. A majority (>= quorum) of nodes have match_index >= N, AND
//   2. log[N].term == cur_term (prevents Figure 8 premature commit of previous-term entries!).
@kboot_ddd::Invariant("raft_commit_rule")
fn calc_commit_index(cur_term: i64, cur_commit: i64, leader_last_idx: i64,
                     match_indices: const i64[:], log_terms_from_1: const i64[:],
                     cluster_size: i64) -> i64 {
    let q = raft_quorum(cluster_size);
    var best = cur_commit;
    var n = leader_last_idx;
    while n > cur_commit {
        let term_n = if n >= 1 && n <= log_terms_from_1.len { log_terms_from_1[n - 1] } else { 0 };
        if term_n == cur_term {
            // Leader itself always has index n
            var acks: i64 = 1;
            for i in match_indices.len {
                if match_indices[i] >= n { acks += 1; }
            }
            if acks >= q {
                best = n;
                break;
            }
        }
        n -= 1;
    }
    return best;
}

// ---------------------------------------------------------------------------
// 2. Streaming Composite Multipart Byte-Range Partitioning
// Anchored in StreamingMultipartAndRangeRead.tla (`RangeReadMatchesExactBytes`)
// ---------------------------------------------------------------------------

struct PartSlicePlan {
    part_idx: i64 = 0,
    local_start: i64 = 0,
    local_len: i64 = 0,
}

// Given part sizes `part_sizes[0..P-1]` and inclusive byte range `[range_start, range_end]`,
// compute the exact sequence of part slices to stream directly to the socket in O(P) time and O(1) data RAM.
fn plan_multipart_range(part_sizes: const i64[:], range_start: i64, range_end: i64,
                        out: PartSlicePlan[>..]&) -> i64 {
    out.clear();
    if range_start < 0 || range_end < range_start { return 0; }
    var total_planned: i64 = 0;
    var offset: i64 = 0;
    for i in part_sizes.len {
        let psz = part_sizes[i];
        let p_end = offset + psz - 1;
        if psz > 0 && p_end >= range_start && offset <= range_end {
            let s = if range_start > offset { range_start - offset } else { 0 };
            let e = if range_end < p_end { range_end - offset } else { psz - 1 };
            let take = e - s + 1;
            if take > 0 {
                out.push(PartSlicePlan { part_idx: i, local_start: s, local_len: take });
                total_planned += take;
            }
        }
        offset += psz;
    }
    return total_planned;
}

// ---------------------------------------------------------------------------
// 3. Persistent Outbox Exponential Backoff & Token-Bucket Rate Limiter
// Anchored in OutboxRetryAndRateLimitSafety.tla
// ---------------------------------------------------------------------------

let MAX_OUTBOX_ATTEMPTS: i64 = 6;

fn calc_outbox_backoff_ms(attempts: i64) -> i64 {
    var delay: i64 = 500;
    let steps = if attempts <= 1 { 0 } else if attempts > 7 { 7 } else { attempts - 1 };
    for _ in steps {
        delay = delay * 2;
        if delay > 60000 { return 60000; }
    }
    return delay;
}

// Determine next status for an outbox event after a delivery attempt.
// Never re-delivers a Delivered or DeadLetter event.
@kboot_ddd::Invariant("outbox_transition_guard")
fn spec_outbox_next_status(cur_status: const u8[:], attempts_after: i64, http_status: i32) -> const u8[:] {
    if cur_status == "Delivered" { return "Delivered"; }
    if cur_status == "DeadLetter" { return "DeadLetter"; }
    if http_status >= 200 && http_status < 300 {
        return "Delivered";
    }
    if attempts_after >= MAX_OUTBOX_ATTEMPTS {
        return "DeadLetter";
    }
    return "Pending";
}

struct TokenBucket {
    actor: u8[..63] = "",
    tokens: i64 = 0,
    capacity: i64 = 100,
    refill_per_sec: i64 = 100,
    last_refill_ms: i64 = 0,
}

// Consume 1 token from a tenant's token bucket. Never lets `tokens` go negative!
@kboot_ddd::Invariant("rate_limit_non_negative")
fn token_bucket_allow(tb: TokenBucket&, now_ms: i64) -> bool {
    if tb.refill_per_sec <= 0 || tb.capacity <= 0 { return true; }
    if tb.last_refill_ms == 0 {
        tb.tokens = tb.capacity;
        tb.last_refill_ms = now_ms;
    } else if now_ms > tb.last_refill_ms {
        let elapsed_ms = now_ms - tb.last_refill_ms;
        let added = (elapsed_ms * tb.refill_per_sec) / 1000;
        if added > 0 {
            tb.tokens = tb.tokens + added;
            if tb.tokens > tb.capacity { tb.tokens = tb.capacity; }
            tb.last_refill_ms = now_ms;
        }
    }
    if tb.tokens <= 0 {
        tb.tokens = 0;
        return false;
    }
    tb.tokens -= 1;
    return true;
}
