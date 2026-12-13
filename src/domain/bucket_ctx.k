// Bounded Context: Bucket (S3 Buckets, Versioning, Quota, Object Lock Config,
// Lifecycle ILM Rules, PublicAccessBlock, Tagging, CORS)
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.

namespace bucket_ctx;

import std;
import json;
import kboot_ddd;

@kboot_ddd::BoundedContext("bucket", "1.0")
struct BucketContext {}

// ---------------------------------------------------------------------------
// Value Objects & Strict S3 Validation Rules
// ---------------------------------------------------------------------------

// S3 bucket name rules (RFC 1123 + AWS S3 + RustFS reserved prefix parity):
//  - Length 3..63
//  - Lowercase ASCII letters, digits, hyphens, dots
//  - Starts & ends with letter or digit
//  - No consecutive dots "..", no ".-" or "-."
//  - Must not look like an IPv4 address (4 dot-separated numeric octets)
@kboot_ddd::Invariant("valid_bucket_name")
fn bucket_name_valid(name: const u8[:]) -> bool {
    if name.len < 3 || name.len > 63 { return false; }
    let first = name[0];
    let last = name[name.len - 1];
    let first_ok = (first >= 'a' && first <= 'z') || (first >= '0' && first <= '9');
    let last_ok = (last >= 'a' && last <= 'z') || (last >= '0' && last <= '9');
    if !first_ok || !last_ok { return false; }

    var prev: u8 = 0;
    var dots: i64 = 0;
    var all_digits_or_dots = true;
    for c in name {
        let ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if !ok { return false; }
        if c == '.' {
            dots += 1;
            if prev == '.' || prev == '-' { return false; }
        } else if c == '-' {
            all_digits_or_dots = false;
            if prev == '.' { return false; }
        } else if c < '0' || c > '9' {
            all_digits_or_dots = false;
        }
        prev = c;
    }
    if all_digits_or_dots && dots == 3 { return false; }
    if starts_with(name, "xn--") || ends_with(name, "-s3alias") { return false; }
    return true;
}

fn versioning_status_valid(st: const u8[:]) -> bool {
    return st == "Unversioned" || st == "Enabled" || st == "Suspended";
}

// AWS S3 tag key/value validation (matching RustFS / AWS parity):
// Key: 1..128 chars, Value: 0..256 chars, allowed charset: alphanumeric, space, + - = . _ : / @
@kboot_ddd::Invariant("valid_tag_kv")
fn tag_char_valid(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == ' ' || c == '+' || c == '-' || c == '=' || c == '.' ||
           c == '_' || c == ':' || c == '/' || c == '@';
}

fn tag_kv_valid(k: const u8[:], v: const u8[:]) -> bool {
    if k.len == 0 || k.len > 128 || v.len > 256 { return false; }
    for c in k { if !tag_char_valid(c) { return false; } }
    for c in v { if !tag_char_valid(c) { return false; } }
    return true;
}

// Lifecycle rule ID must not contain control characters (prevents header injection in x-amz-expiration)
@kboot_ddd::Invariant("valid_lifecycle_rule_id")
fn lifecycle_rule_id_valid(id: const u8[:]) -> bool {
    if id.len == 0 || id.len > 255 { return false; }
    for c in id {
        if c < 32 || c == 127 { return false; }
    }
    return true;
}

@kboot_ddd::ValueObject("PublicAccessBlock")
struct PublicAccessBlock {
    block_public_acls: bool = false,
    ignore_public_acls: bool = false,
    block_public_policy: bool = false,
    restrict_public_buckets: bool = false,
}

@kboot_ddd::ValueObject("LifecycleRule")
struct LifecycleRule {
    id: u8[..256] = "",
    prefix: u8[..255] = "",
    enabled: bool = true,
    expiration_days: i64 = 0,
    noncurrent_days: i64 = 0,
    abort_mpu_days: i64 = 0,
    expiration_date_sec: i64 = 0,
    expired_object_delete_marker: bool = false,
    use_filter: bool = false,
    filter_tags_json: u8[..1023] = "",
    invalid_days: bool = false,
}

fn lifecycle_rule_validate(r: const LifecycleRule&) -> kboot_ddd::DomainError {
    if !lifecycle_rule_id_valid(r.id[..]) {
        return kboot_ddd::err_validation("lifecycle_id", "lifecycle rule ID must be 1..255 printable chars");
    }
    if r.invalid_days || r.expiration_days < 0 || r.noncurrent_days < 0 || r.abort_mpu_days < 0 {
        return kboot_ddd::err_validation("lifecycle_days", "lifecycle days must be > 0");
    }
    if r.expiration_days == 0 && r.noncurrent_days == 0 && r.abort_mpu_days == 0 &&
       r.expiration_date_sec == 0 && !r.expired_object_delete_marker {
        return kboot_ddd::err_validation("lifecycle_action", "lifecycle rule must specify at least one action");
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Domain Events
// ---------------------------------------------------------------------------

@kboot_ddd::DomainEventMeta("bucket.created", 1)
struct BucketCreatedEvent { name: u8[..63] = "", region: u8[..31] = "" }

@kboot_ddd::DomainEventMeta("bucket.deleted", 1)
struct BucketDeletedEvent { name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("bucket.versioning_changed", 1)
struct BucketVersioningChangedEvent { name: u8[..63] = "", status: u8[..15] = "" }

@kboot_ddd::DomainEventMeta("bucket.quota_changed", 1)
struct BucketQuotaChangedEvent { name: u8[..63] = "", hard_quota: i64 = 0 }

// ---------------------------------------------------------------------------
// Bucket Aggregate
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Bucket", "bucket")
struct BucketAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    name: u8[..63] = "",
    region: u8[..31] = "us-east-1",
    owner_id: u8[..63] = "kfsadmin",
    versioning: u8[..15] = "Unversioned",
    object_lock_enabled: bool = false,
    default_retention_mode: u8[..15] = "",
    default_retention_days: i64 = 0,
    hard_quota_bytes: i64 = 0,
    used_bytes: i64 = 0,
    object_count: i64 = 0,
    pab: PublicAccessBlock = PublicAccessBlock { .. },
    policy_json: u8[..4095] = "",
    cors_json: u8[..2047] = "",
}

fn bucket_create(name: const u8[:], region: const u8[:], owner_id: const u8[:],
                 object_lock_enabled: bool,
                 events: kboot_ddd::EventCollector&,
                 corr: const kboot_ddd::CorrelationContext&) -> BucketAggregate, kboot_ddd::DomainError {
    if !bucket_name_valid(name) {
        return BucketAggregate { .. }, kboot_ddd::err_validation("bucket", "invalid S3 bucket name");
    }
    let reg: const u8[:] = if region.len > 0 { region } else { "us-east-1" };
    let own: const u8[:] = if owner_id.len > 0 { owner_id } else { "kfsadmin" };
    // Object Lock automatically enables Versioning per AWS S3 specification
    let ver: const u8[:] = if object_lock_enabled { "Enabled" } else { "Unversioned" };

    var b = BucketAggregate {
        meta: kboot_ddd::aggregate_create("bkt"),
        name: kboot_ddd::clip(name, 63),
        region: kboot_ddd::clip(reg, 31),
        owner_id: kboot_ddd::clip(own, 63),
        versioning: kboot_ddd::clip(ver, 15),
        object_lock_enabled: object_lock_enabled,
        ..
    };
    var pl: u8[>..] = [];
    format(pl, "{\"bucket\":\"", b.name[..], "\",\"region\":\"", b.region[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "bucket.created", "Bucket", b.meta, corr, pl[..]);
    return b, kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("versioning_transition")
fn bucket_set_versioning(b: BucketAggregate&, new_status: const u8[:],
                         events: kboot_ddd::EventCollector&,
                         corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if new_status != "Enabled" && new_status != "Suspended" {
        return kboot_ddd::err_validation("versioning", "status must be Enabled or Suspended");
    }
    // Object Lock buckets cannot suspend versioning (AWS S3 / RustFS invariant)
    if b.object_lock_enabled && new_status == "Suspended" {
        return kboot_ddd::err_invariant("object_lock_versioning", "cannot suspend versioning on an Object Lock enabled bucket");
    }
    b.versioning = kboot_ddd::clip(new_status, 15);
    kboot_ddd::aggregate_touch(b.meta);
    var pl: u8[>..] = [];
    format(pl, "{\"bucket\":\"", b.name[..], "\",\"versioning\":\"", b.versioning[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "bucket.versioning_changed", "Bucket", b.meta, corr, pl[..]);
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("object_lock_config")
fn bucket_set_default_retention(b: BucketAggregate&, mode: const u8[:], days: i64) -> kboot_ddd::DomainError {
    if !b.object_lock_enabled {
        if b.versioning[..] != "Enabled" {
            return kboot_ddd::err_conflict("InvalidBucketState", "Versioning must be 'Enabled' on the bucket to apply an Object Lock configuration");
        }
        b.object_lock_enabled = true;
    }
    if mode.len == 0 && days == 0 {
        b.default_retention_mode = "";
        b.default_retention_days = 0;
        kboot_ddd::aggregate_touch(b.meta);
        return kboot_ddd::ok_err();
    }
    if mode != "GOVERNANCE" && mode != "COMPLIANCE" {
        return kboot_ddd::err_validation("MalformedXML", "retention mode must be GOVERNANCE or COMPLIANCE");
    }
    if days <= 0 || days > 36500 {
        return kboot_ddd::err_validation("InvalidArgument", "default retention days must be in 1..36500");
    }
    b.default_retention_mode = kboot_ddd::clip(mode, 15);
    b.default_retention_days = days;
    kboot_ddd::aggregate_touch(b.meta);
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("quota_admission")
fn spec_quota_allows(b: const BucketAggregate&, delta_bytes: i64) -> kboot_ddd::SpecResult {
    if b.hard_quota_bytes <= 0 { return kboot_ddd::spec_ok(); }
    if delta_bytes <= 0 { return kboot_ddd::spec_ok(); }
    if b.used_bytes + delta_bytes > b.hard_quota_bytes {
        return kboot_ddd::spec_fail("bucket hard quota exceeded");
    }
    return kboot_ddd::spec_ok();
}

@kboot_ddd::Invariant("bucket_empty_for_delete")
fn spec_bucket_empty_for_delete(live_objects: i64, active_mpus: i64) -> kboot_ddd::SpecResult {
    if live_objects > 0 || active_mpus > 0 {
        return kboot_ddd::spec_fail("The bucket you tried to delete is not empty");
    }
    return kboot_ddd::spec_ok();
}

fn bucket_set_quota(b: BucketAggregate&, hard_quota_bytes: i64,
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if hard_quota_bytes < 0 {
        return kboot_ddd::err_validation("quota", "hard_quota_bytes must be >= 0");
    }
    b.hard_quota_bytes = hard_quota_bytes;
    kboot_ddd::aggregate_touch(b.meta);
    var pl: u8[>..] = [];
    format(pl, "{\"bucket\":\"", b.name[..], "\",\"hard_quota_bytes\":", hard_quota_bytes, "}");
    let _ = kboot_ddd::collector_record(events, "bucket.quota_changed", "Bucket", b.meta, corr, pl[..]);
    return kboot_ddd::ok_err();
}
