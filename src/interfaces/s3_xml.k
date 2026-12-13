// Interfaces Layer: Pure-K S3 XML Serializer & Parser + DomainError -> S3 Error Mapping

namespace s3_xml;

import std;
import json;
import kboot_ddd;
import src.domain.bucket_ctx;
import src.domain.object_ctx;
import src.domain.multipart_ctx;
import src.infrastructure.crypto_hash;
import src.application.bucket_service;
import src.application.object_service;

let XML_HDR: const u8[:] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
let S3_NS: const u8[:]   = "http://s3.amazonaws.com/doc/2006-03-01/";

fn xml_escape(s: const u8[:], out: u8[>..]&) {
    for c in s {
        if c == '&' { out.append("&amp;"); }
        else if c == '<' { out.append("&lt;"); }
        else if c == '>' { out.append("&gt;"); }
        else if c == '"' { out.append("&quot;"); }
        else if c == '\'' { out.append("&apos;"); }
        else { out.push(c); }
    }
}

fn xml_unescape(s: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '&' {
            if starts_with(s[i..], "&amp;") { out.push('&'); i += 5; continue; }
            if starts_with(s[i..], "&lt;") { out.push('<'); i += 4; continue; }
            if starts_with(s[i..], "&gt;") { out.push('>'); i += 4; continue; }
            if starts_with(s[i..], "&quot;") { out.push('"'); i += 6; continue; }
            if starts_with(s[i..], "&apos;") { out.push('\''); i += 6; continue; }
            if i + 3 < s.len && s[i + 1] == '#' {
                let semi = find(s[i + 2..], ";");
                if semi > 0 && semi <= 8 {
                    let body = s[i + 2..i + 2 + semi];
                    var cp: i64 = 0;
                    var ok = false;
                    if body.len > 1 && (body[0] == 'x' || body[0] == 'X') {
                        cp, ok = parse_int(body[1..], 16);
                    } else {
                        cp, ok = parse_int(body, 10);
                    }
                    if ok && cp >= 0 && cp <= 127 {
                        out.push(cp as! u8);
                        i += 2 + semi + 1;
                        continue;
                    }
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
}

// AWS S3 `encoding-type=url` encoder (percent-encodes everything outside RFC 3986 unreserved + '/').
fn url_encode_s3(s: const u8[:], out: u8[>..]&) {
    let hex: const u8[:] = "0123456789ABCDEF";
    for c in s {
        let unres = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                    c == '.' || c == '~' || c == '/';
        if unres {
            out.push(c);
        } else {
            out.push('%');
            out.push(hex[((c as i64) >> 4) & 0xF]);
            out.push(hex[(c as i64) & 0xF]);
        }
    }
}

fn xml_emit_text(s: const u8[:], url_enc: bool, out: u8[>..]&) {
    if url_enc {
        var enc: u8[>..] = [];
        url_encode_s3(s, enc);
        xml_escape(enc[..], out);
    } else {
        xml_escape(s, out);
    }
}

// Extract text inside `<tag>...</tag>` (or `<tag ...>...</tag>`), returning false if not found.
fn xml_tag_value(xml: const u8[:], tag: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var open_pat: u8[>..] = [];
    format(open_pat, "<", tag);
    var close_pat: u8[>..] = [];
    format(close_pat, "</", tag, ">");

    var pos: i64 = 0;
    while pos < xml.len {
        let idx = find(xml[pos..], open_pat[..]);
        if idx < 0 { return false; }
        let s = pos + idx + open_pat.len;
        if s < xml.len && (xml[s] == '>' || xml[s] == '/' || xml[s] == ' ' || xml[s] == '\t' || xml[s] == '\r' || xml[s] == '\n') {
            if xml[s] == '/' {
                if s + 1 < xml.len && xml[s + 1] == '>' { return true; }
                pos = s;
                continue;
            }
            let gt = find(xml[s..], ">");
            if gt < 0 { return false; }
            if gt > 0 && xml[s + gt - 1] == '/' { return true; } // self-closing empty element
            let vstart = s + gt + 1;
            let vend = find(xml[vstart..], close_pat[..]);
            if vend < 0 { return false; }
            xml_unescape(xml[vstart..vstart + vend], out);
            return true;
        }
        pos = s;
    }
    return false;
}

// Iterate repeated `<tag>...</tag>` blocks starting from `cursor` (advances cursor past closing tag).
fn xml_next_block(xml: const u8[:], tag: const u8[:], cursor: i64&, block_out: u8[>..]&) -> bool {
    block_out.clear();
    var open_pat: u8[>..] = [];
    format(open_pat, "<", tag);
    var close_pat: u8[>..] = [];
    format(close_pat, "</", tag, ">");

    var pos = cursor;
    while pos < xml.len {
        let idx = find(xml[pos..], open_pat[..]);
        if idx < 0 { cursor = xml.len; return false; }
        let s = pos + idx + open_pat.len;
        if s < xml.len && (xml[s] == '>' || xml[s] == ' ' || xml[s] == '\t' || xml[s] == '\r' || xml[s] == '\n') {
            let gt = find(xml[s..], ">");
            if gt < 0 { cursor = xml.len; return false; }
            let vstart = s + gt + 1;
            let vend = find(xml[vstart..], close_pat[..]);
            if vend < 0 { cursor = xml.len; return false; }
            block_out.append(xml[vstart..vstart + vend]);
            cursor = vstart + vend + close_pat.len;
            return true;
        }
        pos = s;
    }
    cursor = xml.len;
    return false;
}

// ---------------------------------------------------------------------------
// S3 Error Formatting & DomainError Mapping
// ---------------------------------------------------------------------------

fn format_error_xml(code: const u8[:], msg: const u8[:], resource: const u8[:],
                    req_id: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(XML_HDR);
    out.append("<Error><Code>"); xml_escape(code, out);
    out.append("</Code><Message>"); xml_escape(msg, out);
    out.append("</Message><Resource>"); xml_escape(resource, out);
    out.append("</Resource><RequestId>"); xml_escape(req_id, out);
    out.append("</RequestId></Error>");
}

fn map_domain_err_to_s3(err: const kboot_ddd::DomainError&, resource: const u8[:],
                        req_id: const u8[:], out: u8[>..]&) -> i32 {
    var code: u8[..63] = "InternalError";
    var status: i32 = 500;

    let c = err.code[..];
    let f = err.field[..];
    if c == "NoSuchBucket" { status = 404; code = "NoSuchBucket"; }
    else if c == "NoSuchKey" || c == "DeleteMarker" { status = 404; code = "NoSuchKey"; }
    else if c == "NoSuchUpload" { status = 404; code = "NoSuchUpload"; }
    else if c == "BucketAlreadyOwnedByYou" { status = 409; code = "BucketAlreadyOwnedByYou"; }
    else if c == "BucketAlreadyExists" { status = 409; code = "BucketAlreadyExists"; }
    else if c == "BucketNotEmpty" { status = 409; code = "BucketNotEmpty"; }
    else if c == "InvalidBucketState" || f == "InvalidBucketState" || c == "object_lock_versioning" { status = 409; code = "InvalidBucketState"; }
    else if c == "KMS.NotFoundException" || f == "KMS.NotFoundException" { status = 400; code = "KMS.NotFoundException"; }
    else if c == "PreconditionFailed" { status = 412; code = "PreconditionFailed"; }
    else if c == "BucketQuotaExceeded" { status = 507; code = "BucketQuotaExceeded"; }
    else if c == "BadDigest" || f == "BadDigest" { status = 400; code = "BadDigest"; }
    else if c == "InvalidTag" || f == "InvalidTag" { status = 400; code = "InvalidTag"; }
    else if c == "InvalidPart" || f == "InvalidPart" { status = 400; code = "InvalidPart"; }
    else if c == "InvalidPartOrder" || f == "InvalidPartOrder" { status = 400; code = "InvalidPartOrder"; }
    else if c == "EntityTooSmall" || f == "EntityTooSmall" { status = 400; code = "EntityTooSmall"; }
    else if c == "InvalidRange" || f == "InvalidRange" { status = 416; code = "InvalidRange"; }
    else if c == "MalformedXML" || f == "MalformedXML" { status = 400; code = "MalformedXML"; }
    else if c == "InvalidRequest" || f == "InvalidRequest" { status = 400; code = "InvalidRequest"; }
    else if c == "BadRequest" || f == "BadRequest" { status = 400; code = "BadRequest"; }
    else if c == "InvalidRetentionPeriod" || f == "InvalidRetentionPeriod" { status = 400; code = "InvalidRetentionPeriod"; }
    else if c == "NotImplemented" || f == "NotImplemented" { status = 501; code = "NotImplemented"; }
    else if c == "NoSuchCORSConfiguration" || f == "NoSuchCORSConfiguration" { status = 404; code = "NoSuchCORSConfiguration"; }
    else if c == "ServerSideEncryptionConfigurationNotFoundError" || f == "ServerSideEncryptionConfigurationNotFoundError" { status = 404; code = "ServerSideEncryptionConfigurationNotFoundError"; }
    else if c == "NoSuchPublicAccessBlockConfiguration" || f == "NoSuchPublicAccessBlockConfiguration" { status = 404; code = "NoSuchPublicAccessBlockConfiguration"; }
    else if c == "AccessDenied" || f == "AccessDenied" { status = 403; code = "AccessDenied"; }
    else if f == "bucket" { status = 400; code = "InvalidBucketName"; }
    else {
        let st = kboot_ddd::error_http_status(err);
        if st == 400 || st == 422 { status = 400; code = "InvalidArgument"; }
        else if st == 404 { status = 404; code = "NoSuchKey"; }
        else if st == 401 { status = 403; code = "SignatureDoesNotMatch"; }
        else if st == 403 { status = 403; code = "AccessDenied"; }
        else if st == 409 { status = 409; code = "OperationAborted"; }
        else if st == 429 { status = 503; code = "SlowDown"; }
        else { status = 500; code = "InternalError"; }
    }
    format_error_xml(code[..], err.message[..], resource, req_id, out);
    return status;
}

// ---------------------------------------------------------------------------
// S3 XML Response Serializers
// ---------------------------------------------------------------------------

fn format_list_buckets_xml(owner_id: const u8[:], buckets: const bucket_ctx::BucketAggregate[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ListAllMyBucketsResult xmlns=\"", S3_NS, "\"><Owner><ID>");
    xml_escape(owner_id, out);
    out.append("</ID><DisplayName>"); xml_escape(owner_id, out);
    out.append("</DisplayName></Owner><Buckets>");
    for i in buckets.len {
        var ts: u8[>..] = [];
        crypto_hash::format_iso8601(buckets[i].meta.created_at_ms / 1000, ts);
        out.append("<Bucket><Name>"); xml_escape(buckets[i].name[..], out);
        out.append("</Name><CreationDate>"); out.append(ts[..]);
        out.append("</CreationDate></Bucket>");
    }
    out.append("</Buckets></ListAllMyBucketsResult>");
}

fn format_list_objects_v2_xml_ex(bucket: const u8[:], prefix: const u8[:], delimiter: const u8[:],
                                 max_keys: i64, start_after: const u8[:], has_start_after: bool,
                                 cont_token: const u8[:], has_cont_token: bool,
                                 fetch_owner: bool, url_enc: bool, owner_id: const u8[:],
                                 res: const object_service::ListObjectsResult&, out: u8[>..]&) {
    out.clear();
    let kcnt = res.objects.len + res.common_prefixes.len;
    format(out, XML_HDR, "<ListBucketResult xmlns=\"", S3_NS, "\"><Name>");
    xml_escape(bucket, out);
    out.append("</Name><Prefix>"); xml_emit_text(prefix, url_enc, out);
    out.append("</Prefix><KeyCount>"); format(out, kcnt);
    out.append("</KeyCount><MaxKeys>"); format(out, max_keys);
    out.append("</MaxKeys>");
    if delimiter.len > 0 {
        out.append("<Delimiter>"); xml_emit_text(delimiter, url_enc, out); out.append("</Delimiter>");
    }
    if url_enc {
        out.append("<EncodingType>url</EncodingType>");
    }
    if has_cont_token {
        out.append("<ContinuationToken>"); xml_escape(cont_token, out); out.append("</ContinuationToken>");
    }
    if has_start_after {
        out.append("<StartAfter>"); xml_emit_text(start_after, url_enc, out); out.append("</StartAfter>");
    }
    out.append("<IsTruncated>");
    out.append(if res.is_truncated { "true" } else { "false" });
    out.append("</IsTruncated>");
    if res.is_truncated && res.next_token.len > 0 {
        out.append("<NextContinuationToken>"); xml_escape(res.next_token[..], out); out.append("</NextContinuationToken>");
    }
    for i in res.objects.len {
        let o = res.objects[i];
        var ts: u8[>..] = [];
        crypto_hash::format_iso8601(o.meta.updated_at_ms / 1000, ts);
        out.append("<Contents><Key>"); xml_emit_text(o.key[..], url_enc, out);
        out.append("</Key><LastModified>"); out.append(ts[..]);
        out.append("</LastModified><ETag>&quot;"); xml_escape(o.etag[..], out);
        out.append("&quot;</ETag><Size>"); format(out, o.size_bytes);
        out.append("</Size><StorageClass>STANDARD</StorageClass>");
        if fetch_owner {
            out.append("<Owner><ID>"); xml_escape(owner_id, out);
            out.append("</ID><DisplayName>"); xml_escape(owner_id, out);
            out.append("</DisplayName></Owner>");
        }
        out.append("</Contents>");
    }
    for i in res.common_prefixes.len {
        out.append("<CommonPrefixes><Prefix>");
        xml_emit_text(res.common_prefixes[i].prefix[..], url_enc, out);
        out.append("</Prefix></CommonPrefixes>");
    }
    out.append("</ListBucketResult>");
}

fn format_list_objects_v2_xml(bucket: const u8[:], prefix: const u8[:], delimiter: const u8[:],
                              max_keys: i64, cont_token: const u8[:],
                              res: const object_service::ListObjectsResult&, out: u8[>..]&) {
    format_list_objects_v2_xml_ex(bucket, prefix, delimiter, max_keys, "", false, cont_token, cont_token.len > 0, false, false, "kfsadmin", res, out);
}

fn format_list_objects_v1_xml_ex(bucket: const u8[:], prefix: const u8[:], delimiter: const u8[:],
                                 marker: const u8[:], max_keys: i64,
                                 url_enc: bool, owner_id: const u8[:],
                                 res: const object_service::ListObjectsResult&, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ListBucketResult xmlns=\"", S3_NS, "\"><Name>");
    xml_escape(bucket, out);
    out.append("</Name><Prefix>"); xml_escape(prefix, out);
    out.append("</Prefix><Marker>"); xml_emit_text(marker, url_enc, out);
    out.append("</Marker><MaxKeys>"); format(out, max_keys);
    out.append("</MaxKeys>");
    if delimiter.len > 0 {
        out.append("<Delimiter>"); xml_emit_text(delimiter, url_enc, out); out.append("</Delimiter>");
    }
    if url_enc {
        out.append("<EncodingType>url</EncodingType>");
    }
    out.append("<IsTruncated>");
    out.append(if res.is_truncated { "true" } else { "false" });
    out.append("</IsTruncated>");
    if res.is_truncated && res.next_token.len > 0 {
        out.append("<NextMarker>"); xml_emit_text(res.next_token[..], url_enc, out); out.append("</NextMarker>");
    }
    for i in res.objects.len {
        let o = res.objects[i];
        var ts: u8[>..] = [];
        crypto_hash::format_iso8601(o.meta.updated_at_ms / 1000, ts);
        out.append("<Contents><Key>"); xml_emit_text(o.key[..], url_enc, out);
        out.append("</Key><LastModified>"); out.append(ts[..]);
        out.append("</LastModified><ETag>&quot;"); xml_escape(o.etag[..], out);
        out.append("&quot;</ETag><Size>"); format(out, o.size_bytes);
        out.append("</Size><StorageClass>STANDARD</StorageClass><Owner><ID>"); xml_escape(owner_id, out);
        out.append("</ID><DisplayName>"); xml_escape(owner_id, out);
        out.append("</DisplayName></Owner></Contents>");
    }
    for i in res.common_prefixes.len {
        out.append("<CommonPrefixes><Prefix>");
        xml_emit_text(res.common_prefixes[i].prefix[..], url_enc, out);
        out.append("</Prefix></CommonPrefixes>");
    }
    out.append("</ListBucketResult>");
}

fn format_list_objects_v1_xml(bucket: const u8[:], prefix: const u8[:], delimiter: const u8[:],
                              marker: const u8[:], max_keys: i64,
                              res: const object_service::ListObjectsResult&, out: u8[>..]&) {
    format_list_objects_v1_xml_ex(bucket, prefix, delimiter, marker, max_keys, false, "kfsadmin", res, out);
}

fn format_list_versions_xml_ex(bucket: const u8[:], prefix: const u8[:], delimiter: const u8[:],
                               key_marker: const u8[:], vid_marker: const u8[:], max_keys: i64,
                               url_enc: bool, owner_id: const u8[:],
                               res: const object_service::ListVersionsResult&, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ListVersionsResult xmlns=\"", S3_NS, "\"><Name>");
    xml_escape(bucket, out);
    out.append("</Name><Prefix>"); xml_emit_text(prefix, url_enc, out);
    out.append("</Prefix><KeyMarker>"); xml_emit_text(key_marker, url_enc, out);
    out.append("</KeyMarker><VersionIdMarker>"); xml_escape(vid_marker, out);
    out.append("</VersionIdMarker><MaxKeys>"); format(out, max_keys);
    out.append("</MaxKeys>");
    if delimiter.len > 0 {
        out.append("<Delimiter>"); xml_emit_text(delimiter, url_enc, out); out.append("</Delimiter>");
    }
    if url_enc {
        out.append("<EncodingType>url</EncodingType>");
    }
    out.append("<IsTruncated>");
    out.append(if res.is_truncated { "true" } else { "false" });
    out.append("</IsTruncated>");
    if res.is_truncated {
        out.append("<NextKeyMarker>"); xml_emit_text(res.next_key_marker[..], url_enc, out);
        out.append("</NextKeyMarker><NextVersionIdMarker>"); xml_escape(res.next_version_id_marker[..], out);
        out.append("</NextVersionIdMarker>");
    }
    for i in res.versions.len {
        let o = res.versions[i];
        var ts: u8[>..] = [];
        crypto_hash::format_iso8601(o.meta.updated_at_ms / 1000, ts);
        if o.is_delete_marker {
            out.append("<DeleteMarker><Key>"); xml_emit_text(o.key[..], url_enc, out);
            out.append("</Key><VersionId>"); xml_escape(o.version_id[..], out);
            out.append("</VersionId><IsLatest>"); out.append(if o.is_latest { "true" } else { "false" });
            out.append("</IsLatest><LastModified>"); out.append(ts[..]);
            out.append("</LastModified><Owner><ID>"); xml_escape(owner_id, out);
            out.append("</ID><DisplayName>"); xml_escape(owner_id, out);
            out.append("</DisplayName></Owner></DeleteMarker>");
        } else {
            out.append("<Version><Key>"); xml_emit_text(o.key[..], url_enc, out);
            out.append("</Key><VersionId>"); xml_escape(o.version_id[..], out);
            out.append("</VersionId><IsLatest>"); out.append(if o.is_latest { "true" } else { "false" });
            out.append("</IsLatest><LastModified>"); out.append(ts[..]);
            out.append("</LastModified><ETag>&quot;"); xml_escape(o.etag[..], out);
            out.append("&quot;</ETag><Size>"); format(out, o.size_bytes);
            out.append("</Size><StorageClass>STANDARD</StorageClass><Owner><ID>"); xml_escape(owner_id, out);
            out.append("</ID><DisplayName>"); xml_escape(owner_id, out);
            out.append("</DisplayName></Owner></Version>");
        }
    }
    for i in res.common_prefixes.len {
        out.append("<CommonPrefixes><Prefix>");
        xml_emit_text(res.common_prefixes[i].prefix[..], url_enc, out);
        out.append("</Prefix></CommonPrefixes>");
    }
    out.append("</ListVersionsResult>");
}

fn format_list_versions_xml(bucket: const u8[:], prefix: const u8[:], max_keys: i64,
                            versions: const object_ctx::ObjectAggregate[:], out: u8[>..]&) {
    var res = object_service::ListVersionsResult { .. };
    for i in versions.len { res.versions.push(versions[i]); }
    format_list_versions_xml_ex(bucket, prefix, "", "", "", max_keys, false, "kfsadmin", res, out);
}

fn format_copy_object_xml(etag: const u8[:], updated_ms: i64, out: u8[>..]&) {
    out.clear();
    var ts: u8[>..] = [];
    crypto_hash::format_iso8601(updated_ms / 1000, ts);
    format(out, XML_HDR, "<CopyObjectResult xmlns=\"", S3_NS, "\"><LastModified>", ts[..], "</LastModified><ETag>&quot;");
    xml_escape(etag, out);
    out.append("&quot;</ETag></CopyObjectResult>");
}

fn format_delete_result_xml(items: const object_service::BulkDeleteRespItem[:], quiet: bool, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<DeleteResult xmlns=\"", S3_NS, "\">");
    for i in items.len {
        let it = items[i];
        if it.ok {
            if !quiet {
                out.append("<Deleted><Key>"); xml_escape(it.key[..], out); out.append("</Key>");
                if it.version_id.len > 0 {
                    out.append("<VersionId>"); xml_escape(it.version_id[..], out); out.append("</VersionId>");
                }
                if it.delete_marker {
                    out.append("<DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>");
                    xml_escape(it.delete_marker_vid[..], out);
                    out.append("</DeleteMarkerVersionId>");
                }
                out.append("</Deleted>");
            }
        } else {
            out.append("<Error><Key>"); xml_escape(it.key[..], out);
            out.append("</Key>");
            if it.version_id.len > 0 {
                out.append("<VersionId>"); xml_escape(it.version_id[..], out); out.append("</VersionId>");
            }
            out.append("<Code>"); xml_escape(it.err_code[..], out);
            out.append("</Code><Message>"); xml_escape(it.err_msg[..], out);
            out.append("</Message></Error>");
        }
    }
    out.append("</DeleteResult>");
}

fn format_initiate_mpu_xml(bucket: const u8[:], key: const u8[:], upload_id: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<InitiateMultipartUploadResult xmlns=\"", S3_NS, "\"><Bucket>");
    xml_escape(bucket, out);
    out.append("</Bucket><Key>"); xml_escape(key, out);
    out.append("</Key><UploadId>"); xml_escape(upload_id, out);
    out.append("</UploadId></InitiateMultipartUploadResult>");
}

fn format_complete_mpu_xml_ex(bucket: const u8[:], key: const u8[:], etag: const u8[:],
                              ck_algo: const u8[:], ck_val: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<CompleteMultipartUploadResult xmlns=\"", S3_NS, "\"><Location>/");
    xml_escape(bucket, out); out.push('/'); xml_escape(key, out);
    out.append("</Location><Bucket>"); xml_escape(bucket, out);
    out.append("</Bucket><Key>"); xml_escape(key, out);
    out.append("</Key><ETag>&quot;"); xml_escape(etag, out);
    out.append("&quot;</ETag>");
    if ck_algo == "SHA256" && ck_val.len > 0 {
        out.append("<ChecksumSHA256>"); xml_escape(ck_val, out); out.append("</ChecksumSHA256>");
    } else if ck_algo == "CRC64NVME" && ck_val.len > 0 {
        out.append("<ChecksumCRC64NVME>"); xml_escape(ck_val, out); out.append("</ChecksumCRC64NVME>");
    } else if ck_algo == "CRC32" && ck_val.len > 0 {
        out.append("<ChecksumCRC32>"); xml_escape(ck_val, out); out.append("</ChecksumCRC32>");
    } else if ck_algo == "CRC32C" && ck_val.len > 0 {
        out.append("<ChecksumCRC32C>"); xml_escape(ck_val, out); out.append("</ChecksumCRC32C>");
    }
    out.append("</CompleteMultipartUploadResult>");
}

fn format_complete_mpu_xml(bucket: const u8[:], key: const u8[:], etag: const u8[:], out: u8[>..]&) {
    format_complete_mpu_xml_ex(bucket, key, etag, "", "", out);
}

fn format_list_parts_xml(bucket: const u8[:], key: const u8[:], upload_id: const u8[:],
                         parts: const multipart_ctx::MultipartPart[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ListPartsResult xmlns=\"", S3_NS, "\"><Bucket>");
    xml_escape(bucket, out);
    out.append("</Bucket><Key>"); xml_escape(key, out);
    out.append("</Key><UploadId>"); xml_escape(upload_id, out);
    out.append("</UploadId><IsTruncated>false</IsTruncated>");
    for i in parts.len {
        var ts: u8[>..] = [];
        crypto_hash::format_iso8601(parts[i].created_at_ms / 1000, ts);
        format(out, "<Part><PartNumber>", parts[i].part_number, "</PartNumber><LastModified>", ts[..], "</LastModified><ETag>&quot;");
        xml_escape(parts[i].etag[..], out);
        format(out, "&quot;</ETag><Size>", parts[i].size_bytes, "</Size></Part>");
    }
    out.append("</ListPartsResult>");
}

fn format_list_uploads_xml(bucket: const u8[:], uploads: const multipart_ctx::MultipartUploadAggregate[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ListMultipartUploadsResult xmlns=\"", S3_NS, "\"><Bucket>");
    xml_escape(bucket, out);
    out.append("</Bucket><IsTruncated>false</IsTruncated>");
    for i in uploads.len {
        var ts: u8[>..] = [];
        crypto_hash::format_iso8601(uploads[i].meta.created_at_ms / 1000, ts);
        out.append("<Upload><Key>"); xml_escape(uploads[i].key[..], out);
        out.append("</Key><UploadId>"); xml_escape(uploads[i].upload_id[..], out);
        out.append("</UploadId><Initiated>"); out.append(ts[..]);
        out.append("</Initiated></Upload>");
    }
    out.append("</ListMultipartUploadsResult>");
}

fn format_versioning_xml(status: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<VersioningConfiguration xmlns=\"", S3_NS, "\">");
    if status == "Enabled" || status == "Suspended" {
        format(out, "<Status>", status, "</Status>");
    }
    out.append("</VersioningConfiguration>");
}

fn format_location_xml(region: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<LocationConstraint xmlns=\"", S3_NS, "\">");
    if region != "us-east-1" { xml_escape(region, out); }
    out.append("</LocationConstraint>");
}

fn format_tagging_xml(tags: const bucket_service::TagKV[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<Tagging xmlns=\"", S3_NS, "\"><TagSet>");
    for i in tags.len {
        out.append("<Tag><Key>"); xml_escape(tags[i].key[..], out);
        out.append("</Key><Value>"); xml_escape(tags[i].value[..], out);
        out.append("</Value></Tag>");
    }
    out.append("</TagSet></Tagging>");
}

fn format_pab_xml(pab: const bucket_ctx::PublicAccessBlock&, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<PublicAccessBlockConfiguration xmlns=\"", S3_NS, "\">",
        "<BlockPublicAcls>", if pab.block_public_acls { "true" } else { "false" }, "</BlockPublicAcls>",
        "<IgnorePublicAcls>", if pab.ignore_public_acls { "true" } else { "false" }, "</IgnorePublicAcls>",
        "<BlockPublicPolicy>", if pab.block_public_policy { "true" } else { "false" }, "</BlockPublicPolicy>",
        "<RestrictPublicBuckets>", if pab.restrict_public_buckets { "true" } else { "false" }, "</RestrictPublicBuckets>",
        "</PublicAccessBlockConfiguration>");
}

fn format_policy_status_xml(is_public: bool, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<PolicyStatus xmlns=\"", S3_NS, "\"><IsPublic>",
        if is_public { "true" } else { "false" }, "</IsPublic></PolicyStatus>");
}

fn format_bucket_encryption_xml(sse_algo: const u8[:], kms_key_id: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ServerSideEncryptionConfiguration xmlns=\"", S3_NS, "\"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>");
    xml_escape(sse_algo, out);
    out.append("</SSEAlgorithm>");
    if kms_key_id.len > 0 {
        out.append("<KMSMasterKeyID>");
        xml_escape(kms_key_id, out);
        out.append("</KMSMasterKeyID>");
    }
    out.append("</ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>");
}

fn format_object_lock_xml(b: const bucket_ctx::BucketAggregate&, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<ObjectLockConfiguration xmlns=\"", S3_NS, "\"><ObjectLockEnabled>Enabled</ObjectLockEnabled>");
    if b.default_retention_mode.len > 0 && b.default_retention_days > 0 {
        format(out, "<Rule><DefaultRetention><Mode>", b.default_retention_mode[..],
            "</Mode><Days>", b.default_retention_days, "</Days></DefaultRetention></Rule>");
    }
    out.append("</ObjectLockConfiguration>");
}

fn format_retention_xml(mode: const u8[:], until_sec: i64, out: u8[>..]&) {
    out.clear();
    var ts: u8[>..] = [];
    crypto_hash::format_iso8601(until_sec, ts);
    format(out, XML_HDR, "<Retention xmlns=\"", S3_NS, "\"><Mode>", mode, "</Mode><RetainUntilDate>", ts[..], "</RetainUntilDate></Retention>");
}

fn format_legal_hold_xml(on: bool, out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<LegalHold xmlns=\"", S3_NS, "\"><Status>", if on { "ON" } else { "OFF" }, "</Status></LegalHold>");
}

fn format_lifecycle_xml(rules: const bucket_ctx::LifecycleRule[:], out: u8[>..]&) {
    out.clear();
    format(out, XML_HDR, "<LifecycleConfiguration xmlns=\"", S3_NS, "\">");
    for i in rules.len {
        let r = rules[i];
        out.append("<Rule><ID>"); xml_escape(r.id[..], out); out.append("</ID>");
        if !r.use_filter {
            out.append("<Prefix>"); xml_escape(r.prefix[..], out); out.append("</Prefix>");
        } else if r.filter_tags_json.len == 0 {
            if r.prefix.len == 0 {
                out.append("<Filter/>");
            } else {
                out.append("<Filter><Prefix>"); xml_escape(r.prefix[..], out); out.append("</Prefix></Filter>");
            }
        } else {
            var nodes: json::Node[>..] = [];
            var jbuf: u8[>..] = [];
            let doc, jerr = json::parse(r.filter_tags_json[..], nodes, jbuf);
            var tcnt: i64 = 0;
            if jerr.len == 0 && doc {
                match doc.val {
                    Arr => {
                        var c = doc.first;
                        while c { tcnt += 1; c .= c.next; }
                    },
                    _ => {},
                }
            }
            out.append("<Filter>");
            let need_and = r.prefix.len > 0 || tcnt > 1;
            if need_and { out.append("<And>"); }
            if r.prefix.len > 0 { out.append("<Prefix>"); xml_escape(r.prefix[..], out); out.append("</Prefix>"); }
            if jerr.len == 0 && doc {
                match doc.val {
                    Arr => {
                        var c = doc.first;
                        while c {
                            let tk, okk = json::as_string(json::member(c, "k"));
                            let tv, okv = json::as_string(json::member(c, "v"));
                            if okk && okv {
                                out.append("<Tag><Key>"); xml_escape(tk, out);
                                out.append("</Key><Value>"); xml_escape(tv, out);
                                out.append("</Value></Tag>");
                            }
                            c .= c.next;
                        }
                    },
                    _ => {},
                }
            }
            if need_and { out.append("</And>"); }
            out.append("</Filter>");
        }
        out.append("<Status>");
        out.append(if r.enabled { "Enabled" } else { "Disabled" });
        out.append("</Status>");
        if r.expiration_days > 0 || r.expiration_date_sec > 0 || r.expired_object_delete_marker {
            out.append("<Expiration>");
            if r.expiration_days > 0 { format(out, "<Days>", r.expiration_days, "</Days>"); }
            if r.expiration_date_sec > 0 {
                var ds: u8[>..] = [];
                crypto_hash::format_iso8601(r.expiration_date_sec, ds);
                out.append("<Date>"); out.append(ds[..]); out.append("</Date>");
            }
            if r.expired_object_delete_marker {
                out.append("<ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker>");
            }
            out.append("</Expiration>");
        }
        if r.noncurrent_days > 0 { format(out, "<NoncurrentVersionExpiration><NoncurrentDays>", r.noncurrent_days, "</NoncurrentDays></NoncurrentVersionExpiration>"); }
        if r.abort_mpu_days > 0 { format(out, "<AbortIncompleteMultipartUpload><DaysAfterInitiation>", r.abort_mpu_days, "</DaysAfterInitiation></AbortIncompleteMultipartUpload>"); }
        out.append("</Rule>");
    }
    out.append("</LifecycleConfiguration>");
}

// ---------------------------------------------------------------------------
// S3 XML Request Parsers
// ---------------------------------------------------------------------------

fn parse_tagging_xml(xml: const u8[:], out: bucket_service::TagKV[>..]&) -> bool {
    var cur: i64 = 0;
    var blk: u8[>..] = [];
    var k: u8[>..] = [];
    var v: u8[>..] = [];
    while xml_next_block(xml, "Tag", cur, blk) {
        if !xml_tag_value(blk[..], "Key", k) { return false; }
        let _ = xml_tag_value(blk[..], "Value", v);
        out.push(bucket_service::TagKV {
            key: kboot_ddd::clip(k[..], 129),
            value: kboot_ddd::clip(v[..], 257),
        });
    }
    return true;
}

fn parse_pab_xml(xml: const u8[:], out: bucket_ctx::PublicAccessBlock&) -> bool {
    var v: u8[>..] = [];
    out = bucket_ctx::PublicAccessBlock { .. };
    if xml_tag_value(xml, "BlockPublicAcls", v) { out.block_public_acls = trim(v[..]) == "true"; }
    if xml_tag_value(xml, "IgnorePublicAcls", v) { out.ignore_public_acls = trim(v[..]) == "true"; }
    if xml_tag_value(xml, "BlockPublicPolicy", v) { out.block_public_policy = trim(v[..]) == "true"; }
    if xml_tag_value(xml, "RestrictPublicBuckets", v) { out.restrict_public_buckets = trim(v[..]) == "true"; }
    return true;
}

fn parse_complete_mpu_xml(xml: const u8[:], out: multipart_ctx::CompletedPartSpec[>..]&) -> bool {
    var cur: i64 = 0;
    var blk: u8[>..] = [];
    var pn_s: u8[>..] = [];
    var et_s: u8[>..] = [];
    var ck_s256: u8[>..] = [];
    var ck_c64: u8[>..] = [];
    var ck_c32: u8[>..] = [];
    var ck_c32c: u8[>..] = [];
    while xml_next_block(xml, "Part", cur, blk) {
        if !xml_tag_value(blk[..], "PartNumber", pn_s) { return false; }
        if !xml_tag_value(blk[..], "ETag", et_s) { return false; }
        let pnum, ok = parse_int(trim(pn_s[..]), 10);
        if !ok { return false; }
        let _ = xml_tag_value(blk[..], "ChecksumSHA256", ck_s256);
        let _ = xml_tag_value(blk[..], "ChecksumCRC64NVME", ck_c64);
        let _ = xml_tag_value(blk[..], "ChecksumCRC32", ck_c32);
        let _ = xml_tag_value(blk[..], "ChecksumCRC32C", ck_c32c);
        out.push(multipart_ctx::CompletedPartSpec {
            part_number: pnum,
            etag: kboot_ddd::clip(trim(et_s[..]), 63),
            checksum_sha256: kboot_ddd::clip(trim(ck_s256[..]), 63),
            checksum_crc64nvme: kboot_ddd::clip(trim(ck_c64[..]), 31),
            checksum_crc32: kboot_ddd::clip(trim(ck_c32[..]), 31),
            checksum_crc32c: kboot_ddd::clip(trim(ck_c32c[..]), 31),
        });
    }
    return out.len > 0;
}

fn parse_delete_objects_xml(xml: const u8[:], quiet_out: bool&,
                            items_out: object_service::BulkDeleteReqItem[>..]&) -> bool {
    var qv: u8[>..] = [];
    quiet_out = xml_tag_value(xml, "Quiet", qv) && trim(qv[..]) == "true";
    var cur: i64 = 0;
    var blk: u8[>..] = [];
    var k: u8[>..] = [];
    var vid: u8[>..] = [];
    var et: u8[>..] = [];
    while xml_next_block(xml, "Object", cur, blk) {
        if !xml_tag_value(blk[..], "Key", k) { return false; }
        let _ = xml_tag_value(blk[..], "VersionId", vid);
        let has_e = xml_tag_value(blk[..], "ETag", et);
        items_out.push(object_service::BulkDeleteReqItem {
            key: kboot_ddd::clip(k[..], 511),
            version_id: kboot_ddd::clip(vid[..], 63),
            has_etag: has_e,
            etag: kboot_ddd::clip(et[..], 63),
        });
        if items_out.len > 1000 { return false; }
    }
    return items_out.len > 0;
}

fn parse_lifecycle_xml(xml: const u8[:], rules_out: bucket_ctx::LifecycleRule[>..]&) -> bool {
    var cur: i64 = 0;
    var blk: u8[>..] = [];
    while xml_next_block(xml, "Rule", cur, blk) {
        var rid: u8[>..] = [];
        var pfx: u8[>..] = [];
        var st: u8[>..] = [];
        if !xml_tag_value(blk[..], "ID", rid) || trim(rid[..]).len == 0 {
            rid.clear();
            kboot_ddd::uuid_v4(rid);
        }
        if !xml_tag_value(blk[..], "Status", st) { return false; }
        let st_t = trim(st[..]);
        if st_t != "Enabled" && st_t != "Disabled" { return false; }

        var use_filter = false;
        var filt: u8[>..] = [];
        var tags_json: u8[>..] = [];
        if xml_tag_value(blk[..], "Filter", filt) {
            use_filter = true;
            var and_blk: u8[>..] = [];
            let has_and = xml_tag_value(filt[..], "And", and_blk);
            let search_in: const u8[:] = if has_and { and_blk[..] } else { filt[..] };
            let _ = xml_tag_value(search_in, "Prefix", pfx);
            var tcur: i64 = 0;
            var tblk: u8[>..] = [];
            var tk: u8[>..] = [];
            var tv: u8[>..] = [];
            var tcnt: i64 = 0;
            while xml_next_block(search_in, "Tag", tcur, tblk) {
                if xml_tag_value(tblk[..], "Key", tk) {
                    let _ = xml_tag_value(tblk[..], "Value", tv);
                    if tcnt == 0 { tags_json.push('['); } else { tags_json.push(','); }
                    tags_json.append("{\"k\":"); json::format_string(tags_json, tk[..]);
                    tags_json.append(",\"v\":"); json::format_string(tags_json, tv[..]);
                    tags_json.push('}');
                    tcnt += 1;
                }
            }
            if tcnt > 0 { tags_json.push(']'); }
        } else {
            let _ = xml_tag_value(blk[..], "Prefix", pfx);
        }

        var exp_d: i64 = 0;
        var exp_date: i64 = 0;
        var exp_dm = false;
        var nc_d: i64 = 0;
        var mpu_d: i64 = 0;
        var inv_days = false;
        var sub: u8[>..] = [];
        var dv: u8[>..] = [];
        if xml_tag_value(blk[..], "Expiration", sub) {
            if xml_tag_value(sub[..], "Days", dv) {
                let n, ok = parse_int(trim(dv[..]), 10);
                if !ok { return false; }
                if n <= 0 { inv_days = true; } else { exp_d = n; }
            }
            if xml_tag_value(sub[..], "Date", dv) {
                let ts, ok = crypto_hash::parse_lifecycle_date(trim(dv[..]));
                if !ok { return false; }
                exp_date = ts;
            }
            if xml_tag_value(sub[..], "ExpiredObjectDeleteMarker", dv) {
                let dms = trim(dv[..]);
                if dms == "true" { exp_dm = true; }
                else if dms != "false" { return false; }
            }
        }
        if xml_tag_value(blk[..], "NoncurrentVersionExpiration", sub) && xml_tag_value(sub[..], "NoncurrentDays", dv) {
            let n, ok = parse_int(trim(dv[..]), 10);
            if !ok { return false; }
            if n <= 0 { inv_days = true; } else { nc_d = n; }
        }
        if xml_tag_value(blk[..], "AbortIncompleteMultipartUpload", sub) && xml_tag_value(sub[..], "DaysAfterInitiation", dv) {
            let n, ok = parse_int(trim(dv[..]), 10);
            if !ok { return false; }
            if n <= 0 { inv_days = true; } else { mpu_d = n; }
        }
        var tr_cur: i64 = 0;
        var tr_blk: u8[>..] = [];
        while xml_next_block(blk[..], "Transition", tr_cur, tr_blk) {
            if xml_tag_value(tr_blk[..], "Date", dv) {
                let _, ok = crypto_hash::parse_lifecycle_date(trim(dv[..]));
                if !ok { return false; }
            }
        }
        rules_out.push(bucket_ctx::LifecycleRule {
            id: kboot_ddd::clip(rid[..], 256),
            prefix: kboot_ddd::clip(pfx[..], 255),
            enabled: st_t == "Enabled",
            expiration_days: exp_d,
            noncurrent_days: nc_d,
            abort_mpu_days: mpu_d,
            expiration_date_sec: exp_date,
            expired_object_delete_marker: exp_dm,
            use_filter: use_filter,
            filter_tags_json: kboot_ddd::clip(tags_json[..], 1023),
            invalid_days: inv_days,
        });
    }
    return rules_out.len > 0;
}
