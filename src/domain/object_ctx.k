// Bounded Context: Object (Keys, Versions, DeleteMarkers, Byte Ranges,
// Conditional Preconditions, and Object Lock WORM Retention / Legal Hold)
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.

namespace object_ctx;

import std;
import kboot_ddd;

@kboot_ddd::BoundedContext("object", "1.0")
struct ObjectContext {}

// ---------------------------------------------------------------------------
// Object Key Validation (RustFS / S3 Parity)
// ---------------------------------------------------------------------------

// Valid S3 object key:
//  - Length 1..1024 bytes
//  - No C0 control characters (0x00..0x1F) except TAB(9), LF(10), CR(13)
//  - No path traversal segments "." or ".." and no empty segments "//"
@kboot_ddd::Invariant("valid_object_key")
fn object_key_valid(key: const u8[:]) -> bool {
    if key.len == 0 || key.len > 1024 { return false; }
    if key[0] == '/' { return false; }
    for c in key {
        if c < 32 && c != 9 && c != 10 && c != 13 {
            return false;
        }
    }
    var seg_start: i64 = 0;
    var i: i64 = 0;
    while i <= key.len {
        let is_sep = i == key.len || key[i] == '/';
        if is_sep {
            let seg = key[seg_start..i];
            // Trailing slash is allowed for directory markers (seg.len == 0 at very end)
            if seg.len == 0 && i < key.len {
                return false;
            }
            if seg == "." || seg == ".." {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Byte Range Parser (RFC 9110 / S3 GetObject Range)
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("ByteRange")
struct ByteRange {
    valid: bool = false,
    satisfiable: bool = false,
    start: i64 = 0,
    end: i64 = 0,
}

// Parse `Range: bytes=<spec>` against `total_size`.
// Supports `bytes=start-end`, `bytes=start-`, `bytes=-suffix`.
fn parse_byte_range(header: const u8[:], total_size: i64) -> ByteRange {
    let h = trim(header);
    if !starts_with(h, "bytes=") {
        return ByteRange { valid: false, satisfiable: false, start: 0, end: 0 };
    }
    let spec = trim(h[6..]);
    if spec.len == 0 || find(spec, ",") >= 0 {
        return ByteRange { valid: false, satisfiable: false, start: 0, end: 0 };
    }
    let dash = find(spec, "-");
    if dash < 0 {
        return ByteRange { valid: false, satisfiable: false, start: 0, end: 0 };
    }
    let left = trim(spec[..dash]);
    let right = trim(spec[dash + 1..]);
    if total_size <= 0 {
        return ByteRange { valid: true, satisfiable: false, start: 0, end: 0 };
    }
    if left.len == 0 {
        // Suffix range: bytes=-N
        let suffix, ok = parse_int(right, 10);
        if !ok || suffix <= 0 {
            return ByteRange { valid: true, satisfiable: false, start: 0, end: 0 };
        }
        let s = if suffix >= total_size { 0 } else { total_size - suffix };
        return ByteRange { valid: true, satisfiable: true, start: s, end: total_size - 1 };
    }
    let s, ok1 = parse_int(left, 10);
    if !ok1 || s < 0 {
        return ByteRange { valid: false, satisfiable: false, start: 0, end: 0 };
    }
    if s >= total_size {
        return ByteRange { valid: true, satisfiable: false, start: s, end: total_size - 1 };
    }
    if right.len == 0 {
        return ByteRange { valid: true, satisfiable: true, start: s, end: total_size - 1 };
    }
    let e_raw, ok2 = parse_int(right, 10);
    if !ok2 || e_raw < s {
        return ByteRange { valid: true, satisfiable: false, start: s, end: e_raw };
    }
    let e = if e_raw >= total_size { total_size - 1 } else { e_raw };
    return ByteRange { valid: true, satisfiable: true, start: s, end: e };
}

// ---------------------------------------------------------------------------
// ETag Normalization & Conditional Preconditions
// ---------------------------------------------------------------------------

// Strip surrounding quotes from an ETag value for comparison.
fn normalize_etag(raw: const u8[:]) -> const u8[:] {
    let s = trim(raw);
    if s.len >= 2 && s[0] == '"' && s[s.len - 1] == '"' {
        return s[1..s.len - 1];
    }
    return s;
}

fn etag_is_weak_or_empty(raw: const u8[:]) -> bool {
    let s = trim(raw);
    if s.len == 0 || s == "\"\"" { return true; }
    if starts_with(s, "W/") || starts_with(s, "w/") { return true; }
    return false;
}

// Check if `header_etag` matches `current_etag` (supports "*" and quoted/unquoted).
fn etag_matches(header_etag: const u8[:], exists_live: bool, current_etag: const u8[:]) -> bool {
    let h = trim(header_etag);
    if h == "*" { return exists_live; }
    if !exists_live { return false; }
    return normalize_etag(h) == normalize_etag(current_etag);
}

// Evaluate S3 Conditional Write preconditions (`If-None-Match` and `If-Match`) on PutObject / CompleteMultipartUpload.
// Returns 0 = proceed, 404 = NoSuchKey, 412 = PreconditionFailed, 501 = NotImplemented.
@kboot_ddd::Invariant("conditional_write_precondition")
fn eval_conditional_write(if_none_match: const u8[:], if_match: const u8[:],
                          exists_live: bool, current_etag: const u8[:]) -> i32 {
    let inm = trim(if_none_match);
    if inm.len > 0 {
        if inm != "*" {
            return 501;
        }
        if exists_live { return 412; }
    }
    let im = trim(if_match);
    if im.len > 0 {
        if !exists_live { return 404; }
        if !etag_matches(im, exists_live, current_etag) {
            return 412;
        }
    }
    return 0;
}

// Evaluate S3 Conditional Read preconditions on GetObject / HeadObject.
// Returns 0 = proceed (200/206), 304 = NotModified, 412 = PreconditionFailed.
fn eval_conditional_read(if_match: const u8[:], if_none_match: const u8[:],
                         if_modified_since: i64, if_unmodified_since: i64,
                         current_etag: const u8[:], last_modified_sec: i64) -> i32 {
    let im = trim(if_match);
    if im.len > 0 {
        if !etag_matches(im, true, current_etag) { return 412; }
    }
    let inm = trim(if_none_match);
    if inm.len > 0 {
        if etag_matches(inm, true, current_etag) { return 304; }
    }
    if if_unmodified_since > 0 && im.len == 0 {
        if last_modified_sec > if_unmodified_since { return 412; }
    }
    if if_modified_since > 0 && inm.len == 0 {
        if last_modified_sec <= if_modified_since { return 304; }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Object Aggregate & Object Lock WORM State Machine
// ---------------------------------------------------------------------------

@kboot_ddd::DomainEventMeta("object.put", 1)
struct ObjectPutEvent { bucket: u8[..63] = "", key: u8[..255] = "", version_id: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("object.deleted", 1)
struct ObjectDeletedEvent { bucket: u8[..63] = "", key: u8[..255] = "", version_id: u8[..63] = "" }

@kboot_ddd::Aggregate("Object", "object")
struct ObjectAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    bucket: u8[..63] = "",
    key: u8[..511] = "",
    version_id: u8[..63] = "null",
    is_latest: bool = true,
    is_delete_marker: bool = false,
    content_id: u8[..63] = "",
    size_bytes: i64 = 0,
    stored_len: i64 = 0,
    etag: u8[..63] = "",
    sha256_hex: u8[..64] = "",
    crc32c_hex: u8[..15] = "",
    content_type: u8[..127] = "application/octet-stream",
    user_meta_json: u8[..2047] = "{}",
    sse_mode: u8[..15] = "NONE",
    sse_key_id: u8[..127] = "",
    ssec_key_md5: u8[..32] = "",
    erasure_k: i64 = 1,
    erasure_m: i64 = 0,
    shard_size: i64 = 0,
    retention_mode: u8[..15] = "",
    retain_until_sec: i64 = 0,
    legal_hold: bool = false,
    seq: i64 = 0,
}

// WORM Deletion Guard (anchored in ObjectLockWORM.tla):
//  - LegalHold = ON unconditionally blocks ALL physical deletion (no bypass possible).
//  - COMPLIANCE mode with retain_until_sec > now_sec unconditionally blocks ALL physical deletion (no bypass possible).
//  - GOVERNANCE mode with retain_until_sec > now_sec blocks deletion UNLESS bypass_governance && caller_can_bypass.
@kboot_ddd::Policy("object", "worm_delete_guard")
fn worm_can_delete(obj: const ObjectAggregate&, now_sec: i64,
                   bypass_governance: bool, caller_can_bypass: bool) -> kboot_ddd::DomainError {
    if obj.is_delete_marker {
        return kboot_ddd::ok_err();
    }
    if obj.legal_hold {
        return kboot_ddd::err_forbidden("Access Denied: object is protected by Legal Hold");
    }
    if obj.retention_mode[..] == "COMPLIANCE" && obj.retain_until_sec > now_sec {
        return kboot_ddd::err_forbidden("Access Denied: object is locked under COMPLIANCE retention");
    }
    if obj.retention_mode[..] == "GOVERNANCE" && obj.retain_until_sec > now_sec {
        if !(bypass_governance && caller_can_bypass) {
            return kboot_ddd::err_forbidden("Access Denied: object is locked under GOVERNANCE retention");
        }
    }
    return kboot_ddd::ok_err();
}

// WORM Retention Update Guard (anchored in ObjectLockWORM.tla):
//  - COMPLIANCE mode can NEVER be downgraded to GOVERNANCE and its retain_until_sec can NEVER be shortened.
//  - GOVERNANCE mode can only be shortened or cleared with bypass_governance && caller_can_bypass.
@kboot_ddd::Policy("object", "worm_retention_update_guard")
fn worm_update_retention(obj: ObjectAggregate&, new_mode: const u8[:], new_until_sec: i64,
                         now_sec: i64, bypass_governance: bool, caller_can_bypass: bool) -> kboot_ddd::DomainError {
    if new_mode != "COMPLIANCE" && new_mode != "GOVERNANCE" {
        return kboot_ddd::err_validation("retention_mode", "retention mode must be GOVERNANCE or COMPLIANCE");
    }
    if new_until_sec <= now_sec {
        return kboot_ddd::err_validation("retain_until", "retain-until timestamp must be in the future");
    }
    if obj.retention_mode[..] == "COMPLIANCE" && obj.retain_until_sec > now_sec {
        if new_mode != "COMPLIANCE" {
            return kboot_ddd::err_forbidden("Access Denied: cannot downgrade COMPLIANCE retention to GOVERNANCE");
        }
        if new_until_sec < obj.retain_until_sec {
            return kboot_ddd::err_forbidden("Access Denied: cannot shorten COMPLIANCE retention period");
        }
    } else if obj.retention_mode[..] == "GOVERNANCE" && obj.retain_until_sec > now_sec {
        let shortening = new_until_sec < obj.retain_until_sec;
        let changing_mode = new_mode != "GOVERNANCE";
        if (shortening || changing_mode) && !(bypass_governance && caller_can_bypass) {
            return kboot_ddd::err_forbidden("Access Denied: governance bypass required to modify GOVERNANCE retention");
        }
    }
    obj.retention_mode = kboot_ddd::clip(new_mode, 15);
    obj.retain_until_sec = new_until_sec;
    kboot_ddd::aggregate_touch(obj.meta);
    return kboot_ddd::ok_err();
}
