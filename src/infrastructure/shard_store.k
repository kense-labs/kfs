// Infrastructure Layer: Multi-Drive Reed-Solomon Erasure Shard Store
// Features:
//  - Supports 1..32 drive roots (`DrivePool`) with RS(k, m) erasure coding
//  - Content-addressed immutable shard files (`<drive>/.kfs_shards/<p2>/<cid>.s<i>`)
//  - Atomic `write_file_atomic` commit per drive + strict write quorum enforcement
//  - 72-byte authenticated binary shard header (Magic + geometry + CRC32C + SHA-256)
//  - Silent bitrot detection on EVERY read + transparent GF(2^8) RS reconstruction & read-repair
//  - Online/offline full heal (`heal_content`)

namespace shard_store;

import std;
import os;
import kboot_ddd;
import kboot_auth;
import src.domain.erasure_ctx;
import src.infrastructure.crypto_hash;
import src.infrastructure.peer_rpc;

let SHARD_MAGIC: const u8[:] = "KFS1";
let SHARD_HDR_LEN: i64 = 72;

struct DrivePath {
    path: u8[..255] = "",
}

struct DrivePool {
    drives: DrivePath[32] = [DrivePath { .. }; 32],
    drive_count: i64 = 0,
    erasure: erasure_ctx::ErasureConfig = erasure_ctx::ErasureConfig { data_shards: 1, parity_shards: 0 },
    cluster_secret: u8[..127] = "",
}

fn is_remote_drive(root: const u8[:]) -> bool {
    return starts_with(root, "http://") || starts_with(root, "https://");
}

struct ReadMetrics {
    bitrot_detected: i64 = 0,
    missing_detected: i64 = 0,
    repaired_shards: i64 = 0,
}

struct HealResult {
    healthy_before: i64 = 0,
    bitrot_found: i64 = 0,
    missing_found: i64 = 0,
    repaired: i64 = 0,
    unrecoverable: bool = false,
}

fn mkdir_p_local(path: const u8[:]) -> bool {
    if path.len == 0 { return false; }
    var cur: u8[>..] = [];
    for i in path.len {
        let ch = path[i];
        cur.push(ch);
        if ch == '/' && i > 0 {
            let _ = make_dir(cur[..]);
        }
    }
    return make_dir(cur[..]);
}

// Parse comma-separated drive list and parity count into a validated DrivePool.
// Default parity when `parity_arg < 0`:
//   1 drive -> k=1, m=0
//   2..3 drives -> m=1, k=N-1
//   4..7 drives -> m=2, k=N-2
//   8+ drives -> m=N/4 (at least 2), k=N-m
fn pool_from_csv(drives_csv: const u8[:], parity_arg: i64) -> DrivePool, kboot_ddd::DomainError {
    var pool = DrivePool { .. };
    var pos: i64 = 0;
    while pos < drives_csv.len {
        let comma = find(drives_csv[pos..], ",");
        let end = if comma < 0 { drives_csv.len } else { pos + comma };
        let item = trim(drives_csv[pos..end]);
        if item.len > 0 {
            if pool.drive_count >= erasure_ctx::MAX_TOTAL_SHARDS {
                return pool, kboot_ddd::err_validation("drives", "maximum 32 drives supported");
            }
            pool.drives[pool.drive_count] = DrivePath { path: kboot_ddd::clip(item, 255) };
            pool.drive_count += 1;
        }
        if comma < 0 { break; }
        pos = end + 1;
    }
    if pool.drive_count == 0 {
        return pool, kboot_ddd::err_validation("drives", "at least one drive path is required");
    }
    let n = pool.drive_count;
    var m: i64 = 0;
    if parity_arg >= 0 {
        m = parity_arg;
    } else if n == 1 {
        m = 0;
    } else if n <= 3 {
        m = 1;
    } else if n <= 7 {
        m = 2;
    } else {
        m = n / 4;
        if m < 2 { m = 2; }
    }
    if parity_arg < 0 && n - m > erasure_ctx::MAX_DATA_SHARDS {
        m = n - erasure_ctx::MAX_DATA_SHARDS;
    }
    if m >= n {
        return pool, kboot_ddd::err_validation("parity", "parity shards must be strictly less than drive count");
    }
    let cfg = erasure_ctx::ErasureConfig { data_shards: n - m, parity_shards: m };
    let verr = erasure_ctx::config_validate(cfg);
    if kboot_ddd::is_err(verr) { return pool, verr; }
    pool.erasure = cfg;
    return pool, kboot_ddd::ok_err();
}

fn pool_init_dirs(pool: const DrivePool&) -> i64 {
    var ok_cnt: i64 = 0;
    for i in pool.drive_count {
        let root = pool.drives[i].path[..];
        if is_remote_drive(root) {
            if peer_rpc::remote_shard_ping(root, pool.cluster_secret[..]) {
                ok_cnt += 1;
            }
        } else {
            let sdir = str(root, "/.kfs_shards");
            if mkdir_p_local(sdir[..]) && is_dir(sdir[..]) {
                ok_cnt += 1;
            }
        }
    }
    return ok_cnt;
}

fn pool_healthy_drive_count(pool: const DrivePool&) -> i64 {
    var cnt: i64 = 0;
    for i in pool.drive_count {
        let root = pool.drives[i].path[..];
        if is_remote_drive(root) {
            if peer_rpc::remote_shard_ping(root, pool.cluster_secret[..]) {
                cnt += 1;
            }
        } else if is_dir(root) {
            cnt += 1;
        }
    }
    return cnt;
}

fn shard_file_path(drive_root: const u8[:], content_id: const u8[:], shard_idx: i64,
                   dir_out: u8[>..]&, file_out: u8[>..]&) {
    dir_out.clear();
    file_out.clear();
    let pfx = if content_id.len >= 2 { content_id[..2] } else { "00" };
    format(dir_out, drive_root, "/.kfs_shards/", pfx);
    format(file_out, dir_out[..], "/", content_id, ".s", shard_idx);
}

fn put_u32_be(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xFF) as! u8);
    out.push(((v >> 16) & 0xFF) as! u8);
    out.push(((v >> 8) & 0xFF) as! u8);
    out.push((v & 0xFF) as! u8);
}

fn put_u64_be(out: u8[>..]&, v: u64) {
    out.push(((v >> 56) & 0xFF) as! u8);
    out.push(((v >> 48) & 0xFF) as! u8);
    out.push(((v >> 40) & 0xFF) as! u8);
    out.push(((v >> 32) & 0xFF) as! u8);
    out.push(((v >> 24) & 0xFF) as! u8);
    out.push(((v >> 16) & 0xFF) as! u8);
    out.push(((v >> 8) & 0xFF) as! u8);
    out.push((v & 0xFF) as! u8);
}

fn get_u32_be(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24) | ((b[off + 1] as u32) << 16) |
           ((b[off + 2] as u32) << 8) | b[off + 3];
}

fn get_u64_be(b: const u8[:], off: i64) -> u64 {
    return ((b[off] as u64) << 56) | ((b[off + 1] as u64) << 48) |
           ((b[off + 2] as u64) << 40) | ((b[off + 3] as u64) << 32) |
           ((b[off + 4] as u64) << 24) | ((b[off + 5] as u64) << 16) |
           ((b[off + 6] as u64) << 8) | b[off + 7];
}

// Frame a single shard with 72-byte bitrot-protected binary header.
fn frame_shard(shard_idx: i64, cfg: const erasure_ctx::ErasureConfig&,
               orig_len: i64, shard_bytes: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(SHARD_MAGIC);
    put_u32_be(out, shard_idx as! u32);
    put_u32_be(out, cfg.data_shards as! u32);
    put_u32_be(out, cfg.parity_shards as! u32);
    put_u64_be(out, orig_len as! u64);
    put_u64_be(out, shard_bytes.len as! u64);
    let crc = crypto_hash::crc32c(shard_bytes);
    put_u32_be(out, crc);
    put_u32_be(out, 0); // reserved flags
    let sha = kboot_auth::sha256(shard_bytes);
    out.append(sha[..]);
    out.append(shard_bytes);
}

// Verify a raw shard file's header + CRC32C + SHA-256 bitrot digest.
// Returns 1 = healthy, 0 = corrupt/bitrot.
fn verify_shard_frame(raw: const u8[:], expected_idx: i64, expected_k: i64, expected_m: i64,
                      expected_orig_len: i64, expected_slen: i64) -> bool {
    if expected_orig_len < 0 || expected_slen < 0 { return false; }
    if raw.len != SHARD_HDR_LEN + expected_slen { return false; }
    if !starts_with(raw, SHARD_MAGIC) { return false; }
    let sidx = get_u32_be(raw, 4) as i64;
    let dk = get_u32_be(raw, 8) as i64;
    let pm = get_u32_be(raw, 12) as i64;
    let olen = get_u64_be(raw, 16) as i64;
    let slen = get_u64_be(raw, 24) as i64;
    let stored_crc = get_u32_be(raw, 32);
    if sidx != expected_idx || dk != expected_k || pm != expected_m ||
       olen != expected_orig_len || slen != expected_slen {
        return false;
    }
    let body = raw[SHARD_HDR_LEN..];
    if crypto_hash::crc32c(body) != stored_crc { return false; }
    let calc_sha = kboot_auth::sha256(body);
    return kboot_auth::ct_eq(raw[40..72], calc_sha[..]);
}

// Write a single shard atomically to local or remote peer drive `s`.
fn write_single_shard_sec(drive_root: const u8[:], secret: const u8[:], content_id: const u8[:],
                          shard_idx: i64, cfg: const erasure_ctx::ErasureConfig&, orig_len: i64,
                          shard_bytes: const u8[:]) -> bool {
    var framed: u8[>..] = [];
    frame_shard(shard_idx, cfg, orig_len, shard_bytes, framed);
    if is_remote_drive(drive_root) {
        return peer_rpc::remote_shard_put(drive_root, secret, content_id, shard_idx, framed[..]);
    }
    // Do NOT recreate a removed/unmounted drive root — a missing drive root simulates a failed disk!
    if !is_dir(drive_root) { return false; }
    var dir_p: u8[>..] = [];
    var file_p: u8[>..] = [];
    shard_file_path(drive_root, content_id, shard_idx, dir_p, file_p);
    if !mkdir_p_local(dir_p[..]) { return false; }
    return write_file_atomic(file_p[..], framed[..]);
}

fn write_single_shard(drive_root: const u8[:], content_id: const u8[:], shard_idx: i64,
                      cfg: const erasure_ctx::ErasureConfig&, orig_len: i64,
                      shard_bytes: const u8[:]) -> bool {
    return write_single_shard_sec(drive_root, "", content_id, shard_idx, cfg, orig_len, shard_bytes);
}

// Delete all shard files belonging to `content_id` across all drives (local & remote).
fn delete_content(pool: const DrivePool&, content_id: const u8[:], total_shards: i64) {
    if content_id.len == 0 { return; }
    let n = if total_shards <= pool.drive_count { total_shards } else { pool.drive_count };
    var dir_p: u8[>..] = [];
    var file_p: u8[>..] = [];
    for s in n {
        let drive = pool.drives[s].path[..];
        if is_remote_drive(drive) {
            peer_rpc::remote_shard_delete(drive, pool.cluster_secret[..], content_id, s);
        } else {
            shard_file_path(drive, content_id, s, dir_p, file_p);
            let _ = delete_file(file_p[..]);
        }
    }
}

// Encode & write `payload` across the erasure pool under immutable `content_id`.
// Anchored in ErasureQuorumAndHeal.tla: fails closed & cleans up if < write_quorum drives succeed!
// Returns `(shard_len, written_count, err)`.
fn put_content(pool: const DrivePool&, content_id: const u8[:],
               payload: const u8[:]) -> i64, i64, kboot_ddd::DomainError {
    let cfg = pool.erasure;
    let n = erasure_ctx::total_shards(cfg);
    if n > pool.drive_count {
        return 0, 0, kboot_ddd::err_infra("drive_pool", "erasure geometry exceeds configured drives");
    }
    var shards_flat: u8[>..] = [];
    let slen, eerr = erasure_ctx::rs_encode(cfg, payload, shards_flat);
    if kboot_ddd::is_err(eerr) { return 0, 0, eerr; }

    let wq = erasure_ctx::write_quorum(cfg);
    var written: i64 = 0;
    var written_mask: bool[32] = [false; 32];
    for s in n {
        let drive = pool.drives[s].path[..];
        let slice = if slen == 0 { "" } else { shards_flat[s * slen..(s + 1) * slen] };
        if write_single_shard_sec(drive, pool.cluster_secret[..], content_id, s, cfg, payload.len, slice) {
            written += 1;
            written_mask[s] = true;
        }
    }
    if written < wq {
        var dir_p: u8[>..] = [];
        var file_p: u8[>..] = [];
        for s in n {
            if !written_mask[s] { continue; }
            let drive = pool.drives[s].path[..];
            if is_remote_drive(drive) {
                peer_rpc::remote_shard_delete(drive, pool.cluster_secret[..], content_id, s);
            } else {
                shard_file_path(drive, content_id, s, dir_p, file_p);
                let _ = delete_file(file_p[..]);
            }
        }
        return 0, written, kboot_ddd::err_infra("erasure_write_quorum", "failed to achieve erasure write quorum across drives");
    }
    return slen, written, kboot_ddd::ok_err();
}

// Read & verify `content_id` from the drive pool.
// Automatically detects silent bitrot (CRC32C + SHA-256), reconstructs missing/corrupt shards via GF(2^8) RS,
// and optionally performs inline read-repair (`auto_repair = true`).
fn get_content(pool: const DrivePool&, content_id: const u8[:],
               orig_len: i64, erasure_k: i64, erasure_m: i64, slen: i64,
               auto_repair: bool, payload_out: u8[>..]&,
               metrics: ReadMetrics&) -> kboot_ddd::DomainError {
    payload_out.clear();
    if orig_len < 0 || slen < 0 {
        return kboot_ddd::err_validation("shard_meta", "negative object or shard length");
    }
    let cfg = erasure_ctx::ErasureConfig { data_shards: erasure_k, parity_shards: erasure_m };
    let verr = erasure_ctx::config_validate(cfg);
    if kboot_ddd::is_err(verr) { return verr; }
    let n = erasure_k + erasure_m;
    if n > pool.drive_count {
        return kboot_ddd::err_infra("drive_pool", "object erasure geometry exceeds drive pool");
    }
    if orig_len == 0 {
        return kboot_ddd::ok_err();
    }

    var shards_flat: u8[>..] = [];
    shards_flat.resize(n * slen, 0);
    var present: bool[32] = [false; 32];
    var unreachable: bool[32] = [false; 32];
    var dir_p: u8[>..] = [];
    var file_p: u8[>..] = [];
    var raw: u8[>..] = [];
    var healthy_cnt: i64 = 0;

    for s in n {
        let drive = pool.drives[s].path[..];
        raw.clear();
        if is_remote_drive(drive) {
            let rc = peer_rpc::remote_shard_get(drive, pool.cluster_secret[..], content_id, s, raw);
            if rc != 1 {
                metrics.missing_detected += 1;
                present[s] = false;
                if rc < 0 { unreachable[s] = true; }
                continue;
            }
        } else {
            shard_file_path(drive, content_id, s, dir_p, file_p);
            if !is_dir(drive) || !file_exists(file_p[..]) || !read_file(file_p[..], raw) {
                metrics.missing_detected += 1;
                present[s] = false;
                continue;
            }
        }
        if !verify_shard_frame(raw[..], s, erasure_k, erasure_m, orig_len, slen) {
            metrics.bitrot_detected += 1;
            present[s] = false;
            continue;
        }
        let off = s * slen;
        for i in slen {
            shards_flat[off + i] = raw[SHARD_HDR_LEN + i];
        }
        present[s] = true;
        healthy_cnt += 1;
    }

    if healthy_cnt < erasure_k {
        return kboot_ddd::err_infra("erasure_read_quorum", "fewer than k healthy shards available");
    }

    let derr = erasure_ctx::rs_decode_and_repair(cfg, orig_len, slen, present[..n], shards_flat, payload_out);
    if kboot_ddd::is_err(derr) { return derr; }

    // Inline read-repair: rewrite any missing or bitrot-corrupted shard to reachable online drives
    if auto_repair && healthy_cnt < n {
        for s in n {
            if !present[s] && !unreachable[s] {
                let drive = pool.drives[s].path[..];
                let slice = shards_flat[s * slen..(s + 1) * slen];
                if is_remote_drive(drive) || is_dir(drive) {
                    if write_single_shard_sec(drive, pool.cluster_secret[..], content_id, s, cfg, orig_len, slice) {
                        metrics.repaired_shards += 1;
                    }
                }
            }
        }
    }
    return kboot_ddd::ok_err();
}

// Explicitly inspect & heal one content_id across all drives in the pool.
fn heal_content(pool: const DrivePool&, content_id: const u8[:],
                orig_len: i64, erasure_k: i64, erasure_m: i64, slen: i64) -> HealResult {
    var res = HealResult { .. };
    let n = erasure_k + erasure_m;
    if orig_len == 0 {
        res.healthy_before = n;
        return res;
    }
    var m = ReadMetrics { .. };
    var tmp: u8[>..] = [];
    let err = get_content(pool, content_id, orig_len, erasure_k, erasure_m, slen, true, tmp, m);
    res.bitrot_found = m.bitrot_detected;
    res.missing_found = m.missing_detected;
    res.healthy_before = n - m.bitrot_detected - m.missing_detected;
    res.repaired = m.repaired_shards;
    if kboot_ddd::is_err(err) {
        res.unrecoverable = true;
    }
    return res;
}
