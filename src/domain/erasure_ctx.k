// Bounded Context: Erasure Coding (Pure-K GF(2^8) Systematic Cauchy Reed-Solomon)
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.
//
// Properties:
//  - Primitive polynomial: x^8 + x^4 + x^3 + x^2 + 1 (0x11d), generator g = 2.
//  - Encoding matrix E is (k + m) x k:
//      rows 0..k-1   = I_k (systematic: healthy reads need zero matrix decode!)
//      rows k..k+m-1 = Cauchy matrix C[i][j] = inv((k + i) ^ j)
//  - Because every square submatrix of a Cauchy matrix over GF(2^8) is invertible,
//    ANY k surviving shards out of (k + m) uniquely reconstruct ALL k data shards
//    and ALL m parity shards (MDS-optimal).

namespace erasure_ctx;

import std;
import kboot_ddd;

@kboot_ddd::BoundedContext("erasure", "1.0")
struct ErasureContext {}

let MAX_DATA_SHARDS: i64 = 16;
let MAX_PARITY_SHARDS: i64 = 16;
let MAX_TOTAL_SHARDS: i64 = 32;

@kboot_ddd::ValueObject("ErasureConfig")
struct ErasureConfig {
    data_shards: i64 = 2,
    parity_shards: i64 = 2,
}

@kboot_ddd::Invariant("valid_erasure_geometry")
fn config_validate(cfg: const ErasureConfig&) -> kboot_ddd::DomainError {
    if cfg.data_shards < 1 || cfg.data_shards > MAX_DATA_SHARDS {
        return kboot_ddd::err_validation("data_shards", "data_shards must be in 1..16");
    }
    if cfg.parity_shards < 0 || cfg.parity_shards > MAX_PARITY_SHARDS {
        return kboot_ddd::err_validation("parity_shards", "parity_shards must be in 0..16");
    }
    if cfg.data_shards + cfg.parity_shards > MAX_TOTAL_SHARDS {
        return kboot_ddd::err_validation("shards", "total shards must be <= 32");
    }
    return kboot_ddd::ok_err();
}

fn total_shards(cfg: const ErasureConfig&) -> i64 {
    return cfg.data_shards + cfg.parity_shards;
}

// Minimum healthy shards required to decode (exact MDS read quorum = k).
@kboot_ddd::Invariant("read_quorum")
fn read_quorum(cfg: const ErasureConfig&) -> i64 {
    return cfg.data_shards;
}

// Write quorum: strict majority of total shards, and at least k (for m > 0, requires >= k + ceil(m/2) or >= k+1 when k==m).
// For 1-drive (k=1,m=0): 1. For 4-drive RS(2,2): 3 (survives 1 drive down during write, still leaves 1 parity!).
// For 6-drive RS(4,2): 5. Always >= k and > total/2 when m >= 1.
@kboot_ddd::Invariant("write_quorum")
fn write_quorum(cfg: const ErasureConfig&) -> i64 {
    let n = cfg.data_shards + cfg.parity_shards;
    if cfg.parity_shards == 0 { return cfg.data_shards; }
    let maj = (n / 2) + 1;
    let min_safe = cfg.data_shards + 1;
    let q = if maj > min_safe { maj } else { min_safe };
    return if q > n { n } else { q };
}

fn shard_size_for(payload_len: i64, data_shards: i64) -> i64 {
    if data_shards <= 0 { return 0; }
    if payload_len <= 0 { return 0; }
    return (payload_len + data_shards - 1) / data_shards;
}

// ---------------------------------------------------------------------------
// GF(2^8) Arithmetic Tables (Poly 0x11d)
// ---------------------------------------------------------------------------

struct GfTables {
    exp: u8[512] = [0; 512],
    log: u8[256] = [0; 256],
}

fn gf_init() -> GfTables {
    var t = GfTables { .. };
    var x: i32 = 1;
    for i in 255 {
        t.exp[i] = x as! u8;
        t.exp[i + 255] = x as! u8;
        t.log[x] = i as! u8;
        x = x << 1;
        if (x & 0x100) != 0 {
            x = (x ^ 0x11d) & 0xFF;
        }
    }
    t.exp[510] = t.exp[0];
    t.exp[511] = t.exp[1];
    t.log[0] = 0;
    return t;
}

fn gf_mul(t: const GfTables&, a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 { return 0; }
    let s: i64 = (t.log[a] as i64) + t.log[b];
    return t.exp[s];
}

fn gf_inv(t: const GfTables&, a: u8) -> u8 {
    if a == 0 { return 0; }
    return t.exp[255 - (t.log[a] as i64)];
}

// Build systematic Cauchy encoding matrix E[(k+m) * k] (row-major).
fn build_encode_matrix(t: const GfTables&, k: i64, m: i64, mat: u8[>..]&) {
    mat.clear();
    let total = k + m;
    mat.resize(total * k, 0);
    // Systematic top k rows: Identity
    for r in k {
        mat[r * k + r] = 1;
    }
    // Parity bottom m rows: Cauchy C[i][j] = inv((k + i) ^ j)
    for i in m {
        let row = k + i;
        let xi = row as! u8;
        for j in k {
            let yj = j as! u8;
            mat[row * k + j] = gf_inv(t, xi ^ yj);
        }
    }
}

// Invert a k x k matrix over GF(2^8) using Gauss-Jordan elimination.
// Returns false if singular (impossible for Cauchy submatrices with distinct rows).
fn gf_invert_matrix(t: const GfTables&, src: const u8[:], k: i64, inv_out: u8[>..]&) -> bool {
    if src.len < k * k || k <= 0 { return false; }
    var a: u8[>..] = [];
    a.append(src[..k * k]);
    inv_out.clear();
    inv_out.resize(k * k, 0);
    for i in k { inv_out[i * k + i] = 1; }

    for col in k {
        // Find non-zero pivot at or below `col`
        var piv: i64 = -1;
        for r in col..k {
            if a[r * k + col] != 0 {
                piv = r;
                break;
            }
        }
        if piv < 0 { return false; }
        // Swap row `piv` and row `col`
        if piv != col {
            for j in k {
                let ta = a[col * k + j];
                a[col * k + j] = a[piv * k + j];
                a[piv * k + j] = ta;
                let ti = inv_out[col * k + j];
                inv_out[col * k + j] = inv_out[piv * k + j];
                inv_out[piv * k + j] = ti;
            }
        }
        // Scale pivot row so diagonal = 1
        let diag = a[col * k + col];
        if diag != 1 {
            let d_inv = gf_inv(t, diag);
            for j in k {
                a[col * k + j] = gf_mul(t, a[col * k + j], d_inv);
                inv_out[col * k + j] = gf_mul(t, inv_out[col * k + j], d_inv);
            }
        }
        // Eliminate column `col` in all other rows
        for r in k {
            if r == col { continue; }
            let factor = a[r * k + col];
            if factor == 0 { continue; }
            for j in k {
                a[r * k + j] = a[r * k + j] ^ gf_mul(t, factor, a[col * k + j]);
                inv_out[r * k + j] = inv_out[r * k + j] ^ gf_mul(t, factor, inv_out[col * k + j]);
            }
        }
    }
    return true;
}

// Multiply a shard slice by GF(2^8) scalar `coeff` and XOR into `dst` (pre-sized to shard_len).
fn gf_mul_xor_slice(t: const GfTables&, dst: u8[:], src: const u8[:], coeff: u8) {
    if coeff == 0 { return; }
    if coeff == 1 {
        for i in dst.len {
            dst[i] = dst[i] ^ src[i];
        }
        return;
    }
    let log_c = t.log[coeff] as i64;
    for i in dst.len {
        let b = src[i];
        if b != 0 {
            dst[i] = dst[i] ^ t.exp[log_c + t.log[b]];
        }
    }
}

// ---------------------------------------------------------------------------
// High-Level Encode / Decode API (Flat Packed Shards Buffer)
//
// Shards are packed contiguously into `shards_flat`:
//   shard s occupies bytes [s * shard_len .. (s + 1) * shard_len]
// ---------------------------------------------------------------------------

// Encode `payload` into `k + m` equal-sized shards packed into `shards_flat`.
// Returns `shard_len, err`.
fn rs_encode(cfg: const ErasureConfig&, payload: const u8[:],
             shards_flat: u8[>..]&) -> i64, kboot_ddd::DomainError {
    let verr = config_validate(cfg);
    if kboot_ddd::is_err(verr) { return 0, verr; }
    let k = cfg.data_shards;
    let m = cfg.parity_shards;
    let n = k + m;
    let slen = shard_size_for(payload.len, k);
    shards_flat.clear();
    if slen == 0 {
        return 0, kboot_ddd::ok_err();
    }
    shards_flat.resize(n * slen, 0);

    // Copy systematic data shards 0..k-1 (last shard zero-padded automatically)
    for s in k {
        let start = s * slen;
        if start < payload.len {
            let take = if payload.len - start >= slen { slen } else { payload.len - start };
            for i in take {
                shards_flat[start + i] = payload[start + i];
            }
        }
    }
    if m == 0 {
        return slen, kboot_ddd::ok_err();
    }

    let t = gf_init();
    var mat: u8[>..] = [];
    build_encode_matrix(t, k, m, mat);

    // Compute m parity shards
    for p in m {
        let row = k + p;
        let dst_off = row * slen;
        for d in k {
            let coeff = mat[row * k + d];
            let src_off = d * slen;
            gf_mul_xor_slice(t, shards_flat[dst_off..dst_off + slen], shards_flat[src_off..src_off + slen], coeff);
        }
    }
    return slen, kboot_ddd::ok_err();
}

// Reconstruct all `k + m` shards in `shards_flat` in-place from any >= k present shards,
// where `present[s]` indicates whether shard `s` (length `slen`) is healthy.
// Also writes the original `orig_len` payload into `payload_out`.
fn rs_decode_and_repair(cfg: const ErasureConfig&, orig_len: i64, slen: i64,
                        present: const bool[:], shards_flat: u8[>..]&,
                        payload_out: u8[>..]&) -> kboot_ddd::DomainError {
    let verr = config_validate(cfg);
    if kboot_ddd::is_err(verr) { return verr; }
    let k = cfg.data_shards;
    let m = cfg.parity_shards;
    let n = k + m;
    payload_out.clear();
    if orig_len == 0 {
        return kboot_ddd::ok_err();
    }
    if present.len < n || shards_flat.len < n * slen || slen <= 0 || orig_len > k * slen {
        return kboot_ddd::err_invariant("erasure_shape", "invalid shard buffer dimensions");
    }

    // Count healthy shards & check fast-path (all k data shards present)
    var avail_idx: i64[32] = [0; 32];
    var avail_cnt: i64 = 0;
    var all_data_ok = true;
    var all_shards_ok = true;
    for s in n {
        if present[s] {
            if avail_cnt < k {
                avail_idx[avail_cnt] = s;
            }
            avail_cnt += 1;
        } else {
            all_shards_ok = false;
            if s < k { all_data_ok = false; }
        }
    }
    if avail_cnt < k {
        return kboot_ddd::err_infra("erasure_quorum_lost", "insufficient healthy shards to reconstruct object");
    }

    let t = gf_init();
    var mat: u8[>..] = [];
    build_encode_matrix(t, k, m, mat);

    // If any data shard is missing, invert submatrix of first k healthy shards and recover all data shards
    if !all_data_ok {
        var sub: u8[>..] = [];
        sub.resize(k * k, 0);
        for r in k {
            let src_row = avail_idx[r];
            for c in k {
                sub[r * k + c] = mat[src_row * k + c];
            }
        }
        var inv: u8[>..] = [];
        if !gf_invert_matrix(t, sub[..], k, inv) {
            return kboot_ddd::err_invariant("erasure_singular", "decode matrix inversion failed");
        }
        var recovered: u8[>..] = [];
        recovered.resize(k * slen, 0);
        for d in k {
            let dst_off = d * slen;
            for r in k {
                let coeff = inv[d * k + r];
                let src_off = avail_idx[r] * slen;
                gf_mul_xor_slice(t, recovered[dst_off..dst_off + slen], shards_flat[src_off..src_off + slen], coeff);
            }
        }
        // Write recovered data shards back into shards_flat
        for d in k {
            if !present[d] {
                let off = d * slen;
                for i in slen {
                    shards_flat[off + i] = recovered[off + i];
                }
            }
        }
    }

    // Recompute any missing parity shards so caller can heal missing/corrupted drives
    if !all_shards_ok && m > 0 {
        for p in m {
            let row = k + p;
            if !present[row] {
                let dst_off = row * slen;
                for i in slen { shards_flat[dst_off + i] = 0; }
                for d in k {
                    let coeff = mat[row * k + d];
                    let src_off = d * slen;
                    gf_mul_xor_slice(t, shards_flat[dst_off..dst_off + slen], shards_flat[src_off..src_off + slen], coeff);
                }
            }
        }
    }

    // Extract original payload of exact length `orig_len` from data shards 0..k-1
    payload_out.append(shards_flat[..orig_len]);
    return kboot_ddd::ok_err();
}
