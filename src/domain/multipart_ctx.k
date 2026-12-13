// Bounded Context: Multipart Upload (Initiate, UploadPart, Complete, Abort)
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.

namespace multipart_ctx;

import std;
import kboot_ddd;
import src.domain.object_ctx;

@kboot_ddd::BoundedContext("multipart", "1.0")
struct MultipartContext {}

let MAX_PART_NUMBER: i64 = 10000;

@kboot_ddd::DomainEventMeta("multipart.initiated", 1)
struct MultipartInitiatedEvent { upload_id: u8[..63] = "", bucket: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("multipart.completed", 1)
struct MultipartCompletedEvent { upload_id: u8[..63] = "", etag: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("multipart.aborted", 1)
struct MultipartAbortedEvent { upload_id: u8[..63] = "" }

@kboot_ddd::Aggregate("MultipartUpload", "multipart")
struct MultipartUploadAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    upload_id: u8[..63] = "",
    bucket: u8[..63] = "",
    key: u8[..511] = "",
    content_type: u8[..127] = "application/octet-stream",
    user_meta_json: u8[..2047] = "{}",
    sse_mode: u8[..15] = "NONE",
    sse_key_id: u8[..127] = "",
    ssec_key_md5: u8[..32] = "",
    status: u8[..15] = "Active", // Active | Completed | Aborted
}

@kboot_ddd::Entity("MultipartPart")
struct MultipartPart {
    upload_id: u8[..63] = "",
    part_number: i64 = 0,
    content_id: u8[..63] = "",
    size_bytes: i64 = 0,
    etag: u8[..63] = "",
    created_at_ms: i64 = 0,
}

@kboot_ddd::ValueObject("CompletedPartSpec")
struct CompletedPartSpec {
    part_number: i64 = 0,
    etag: u8[..63] = "",
    checksum_sha256: u8[..63] = "",
    checksum_crc64nvme: u8[..31] = "",
    checksum_crc32: u8[..31] = "",
    checksum_crc32c: u8[..31] = "",
}

@kboot_ddd::Invariant("valid_part_number")
fn part_number_valid(n: i64) -> bool {
    return n >= 1 && n <= MAX_PART_NUMBER;
}

fn multipart_create(bucket: const u8[:], key: const u8[:], content_type: const u8[:],
                    user_meta_json: const u8[:], sse_mode: const u8[:], sse_key_id: const u8[:],
                    ssec_key_md5: const u8[:],
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> MultipartUploadAggregate, kboot_ddd::DomainError {
    if !object_ctx::object_key_valid(key) {
        return MultipartUploadAggregate { .. }, kboot_ddd::err_validation("key", "invalid object key for multipart upload");
    }
    var uid: u8[>..] = [];
    kboot_ddd::new_id_str("mpu", uid);
    let ct: const u8[:] = if content_type.len > 0 { content_type } else { "application/octet-stream" };
    let um: const u8[:] = if user_meta_json.len > 0 { user_meta_json } else { "{}" };
    let sm: const u8[:] = if sse_mode.len > 0 { sse_mode } else { "NONE" };
    var agg = MultipartUploadAggregate {
        meta: kboot_ddd::aggregate_create("mpu"),
        upload_id: kboot_ddd::clip(uid[..], 63),
        bucket: kboot_ddd::clip(bucket, 63),
        key: kboot_ddd::clip(key, 511),
        content_type: kboot_ddd::clip(ct, 127),
        user_meta_json: kboot_ddd::clip(um, 2047),
        sse_mode: kboot_ddd::clip(sm, 15),
        sse_key_id: kboot_ddd::clip(sse_key_id, 127),
        ssec_key_md5: kboot_ddd::clip(ssec_key_md5, 32),
        status: "Active",
    };
    var pl: u8[>..] = [];
    format(pl, "{\"upload_id\":\"", agg.upload_id[..], "\",\"bucket\":\"", agg.bucket[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "multipart.initiated", "MultipartUpload", agg.meta, corr, pl[..]);
    return agg, kboot_ddd::ok_err();
}

// Guard: only Active uploads accept parts, Complete, or Abort (mutual exclusion anchored in MultipartUploadLifecycle.tla)
@kboot_ddd::Invariant("multipart_active_guard")
fn multipart_assert_active(agg: const MultipartUploadAggregate&) -> kboot_ddd::DomainError {
    if agg.status[..] != "Active" {
        return kboot_ddd::err_not_found("NoSuchUpload", "The specified multipart upload does not exist or is already finalized");
    }
    return kboot_ddd::ok_err();
}

// Validate requested part list in CompleteMultipartUpload:
//  - At least 1 part
//  - Strictly ascending part numbers (S3 InvalidPartOrder invariant)
//  - Every requested part exists in `uploaded_parts` with matching normalized ETag
@kboot_ddd::Invariant("multipart_complete_parts_match")
fn validate_complete_parts(requested: const CompletedPartSpec[:],
                           uploaded: const MultipartPart[:]) -> kboot_ddd::DomainError {
    if requested.len == 0 {
        return kboot_ddd::err_validation("MalformedXML", "CompleteMultipartUpload requires at least one part");
    }
    var prev_num: i64 = 0;
    for i in requested.len {
        let req_p = requested[i];
        if !part_number_valid(req_p.part_number) {
            return kboot_ddd::err_validation("InvalidPart", "part number out of range 1..10000");
        }
        if req_p.part_number <= prev_num {
            return kboot_ddd::err_validation("InvalidPartOrder", "The list of parts was not in ascending order");
        }
        prev_num = req_p.part_number;

        var matched = false;
        for j in uploaded.len {
            if uploaded[j].part_number == req_p.part_number {
                let want_e = object_ctx::normalize_etag(req_p.etag[..]);
                let got_e = object_ctx::normalize_etag(uploaded[j].etag[..]);
                if want_e == got_e {
                    matched = true;
                }
                break;
            }
        }
        if !matched {
            return kboot_ddd::err_validation("InvalidPart", "One or more specified parts could not be found or ETag mismatch");
        }
    }
    return kboot_ddd::ok_err();
}

// Enforce S3 minimum non-last part size (5 MiB) when completing multi-part uploads via S3 HTTP API.
fn validate_complete_part_min_sizes(requested: const CompletedPartSpec[:],
                                    uploaded: const MultipartPart[:],
                                    min_part_bytes: i64) -> kboot_ddd::DomainError {
    if requested.len <= 1 || min_part_bytes <= 0 { return kboot_ddd::ok_err(); }
    for i in (requested.len - 1) {
        let pnum = requested[i].part_number;
        for j in uploaded.len {
            if uploaded[j].part_number == pnum {
                if uploaded[j].size_bytes < min_part_bytes {
                    return kboot_ddd::err_validation("EntityTooSmall", "Your proposed upload is smaller than the minimum allowed object size.");
                }
                break;
            }
        }
    }
    return kboot_ddd::ok_err();
}

fn multipart_mark_completed(agg: MultipartUploadAggregate&, final_etag: const u8[:],
                            events: kboot_ddd::EventCollector&,
                            corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    let err = multipart_assert_active(agg);
    if kboot_ddd::is_err(err) { return err; }
    agg.status = "Completed";
    kboot_ddd::aggregate_touch(agg.meta);
    var pl: u8[>..] = [];
    format(pl, "{\"upload_id\":\"", agg.upload_id[..], "\",\"etag\":\"", final_etag, "\"}");
    let _ = kboot_ddd::collector_record(events, "multipart.completed", "MultipartUpload", agg.meta, corr, pl[..]);
    return kboot_ddd::ok_err();
}

fn multipart_mark_aborted(agg: MultipartUploadAggregate&,
                          events: kboot_ddd::EventCollector&,
                          corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    let err = multipart_assert_active(agg);
    if kboot_ddd::is_err(err) { return err; }
    agg.status = "Aborted";
    kboot_ddd::aggregate_touch(agg.meta);
    var pl: u8[>..] = [];
    format(pl, "{\"upload_id\":\"", agg.upload_id[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "multipart.aborted", "MultipartUpload", agg.meta, corr, pl[..]);
    return kboot_ddd::ok_err();
}
