// Infrastructure Layer: Pure-K Cryptographic Hashes (MD5, CRC32C, SHA-256, HMAC-SHA256),
// ISO-8601 / RFC-1123 Time Formatting, and AWS Signature Version 4 (Header + Presigned URL).
// 100% Pure K — zero C code, zero OpenSSL.

namespace crypto_hash;

import std;
import os;
import base64;
import kboot_auth;
import kboot_http;

// ---------------------------------------------------------------------------
// 1. Pure-K MD5 (RFC 1321) — S3 ETag, Content-MD5, SSE-C Key-MD5
// ---------------------------------------------------------------------------

let MD5_S: u32[64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

let MD5_K: u32[64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_block(st: u32[4]&, blk: const u8[:]) {
    var m: u32[16] = [0; 16];
    for i in 16 {
        let j = i * 4;
        m[i] = blk[j] | ((blk[j + 1] as u32) << 8) |
               ((blk[j + 2] as u32) << 16) | ((blk[j + 3] as u32) << 24);
    }
    var a = st[0];
    var b = st[1];
    var c = st[2];
    var d = st[3];
    for i in 64 {
        var f: u32 = 0;
        var g: i64 = 0;
        if i < 16 {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if i < 32 {
            f = (d & b) | ((~d) & c);
            g = (5 * i + 1) & 15;
        } else if i < 48 {
            f = b ^ c ^ d;
            g = (3 * i + 5) & 15;
        } else {
            f = c ^ (b | (~d));
            g = (7 * i) & 15;
        }
        let tmp = d;
        d = c;
        c = b;
        b = b + rotl(a + f + MD5_K[i] + m[g], MD5_S[i]);
        a = tmp;
    }
    st[0] = st[0] + a;
    st[1] = st[1] + b;
    st[2] = st[2] + c;
    st[3] = st[3] + d;
}

fn md5(data: const u8[:]) -> u8[16] {
    var st: u32[4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    var pos: i64 = 0;
    while pos + 64 <= data.len {
        md5_block(st, data[pos..pos + 64]);
        pos += 64;
    }
    var buf: u8[64] = [0; 64];
    var rem = data.len - pos;
    for i in rem { buf[i] = data[pos + i]; }
    buf[rem] = 0x80;
    rem += 1;
    if rem > 56 {
        md5_block(st, buf[..]);
        for i in 64 { buf[i] = 0; }
    }
    let bits: u64 = (data.len as u64) * 8;
    for i in 8 {
        buf[56 + i] = ((bits >> ((i * 8) as u64)) & 0xFF) as! u8;
    }
    md5_block(st, buf[..]);

    var out: u8[16] = [0; 16];
    for i in 4 {
        let v = st[i];
        out[i * 4]     = (v & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 3] = ((v >> 24) & 0xFF) as! u8;
    }
    return out;
}

fn md5_hex(data: const u8[:], out: u8[>..]&) {
    let digest = md5(data);
    kboot_auth::hex_encode(digest[..], out);
}

fn md5_b64(data: const u8[:], out: u8[>..]&) {
    let digest = md5(data);
    base64::encode(out, digest[..]);
}

fn sha256_hex(data: const u8[:], out: u8[>..]&) {
    let digest = kboot_auth::sha256(data);
    kboot_auth::hex_encode(digest[..], out);
}

fn sha256_b64(data: const u8[:], out: u8[>..]&) {
    let digest = kboot_auth::sha256(data);
    base64::encode(out, digest[..]);
}

// Pure-K SHA-1 & HMAC-SHA1 (RFC 3174 / RFC 2104 — required for S3 Browser POST Policy signatures)
fn sha1_rotl(v: u32, n: u32) -> u32 {
    return (v << n) | (v >> (32 - n));
}

fn sha1_raw(data: const u8[:]) -> u8[20] {
    var msg: u8[>..] = [];
    msg.append(data);
    let bit_len: u64 = (data.len as! u64) * 8;
    msg.push(0x80);
    while (msg.len % 64) != 56 { msg.push(0); }
    for i in 8 {
        let shift: u64 = ((7 - i) as! u64) * 8;
        msg.push(((bit_len >> shift) & 0xFF) as! u8);
    }
    var h0: u32 = 0x67452301;
    var h1: u32 = 0xEFCDAB89;
    var h2: u32 = 0x98BADCFE;
    var h3: u32 = 0x10325476;
    var h4: u32 = 0xC3D2E1F0;

    var w: u32[80] = [0; 80];
    var off: i64 = 0;
    while off < msg.len {
        for i in 16 {
            let p = off + i * 4;
            w[i] = ((msg[p] as! u32) << 24) | ((msg[p + 1] as! u32) << 16) |
                   ((msg[p + 2] as! u32) << 8) | msg[p + 3];
        }
        for i in 16..80 {
            w[i] = sha1_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4;
        for i in 80 {
            var f: u32 = 0;
            var k: u32 = 0;
            if i < 20 { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if i < 40 { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            let tmp = sha1_rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = sha1_rotl(b, 30); b = a; a = tmp;
        }
        h0 = h0 + a; h1 = h1 + b; h2 = h2 + c; h3 = h3 + d; h4 = h4 + e;
        off += 64;
    }
    var out: u8[20] = [0; 20];
    let hs: u32[5] = [h0, h1, h2, h3, h4];
    for i in 5 {
        out[i * 4]     = ((hs[i] >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((hs[i] >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((hs[i] >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (hs[i] & 0xFF) as! u8;
    }
    return out;
}

fn hmac_sha1_b64(key: const u8[:], msg: const u8[:], out: u8[>..]&) {
    var kblk: u8[64] = [0; 64];
    if key.len > 64 {
        let kh = sha1_raw(key);
        for i in 20 { kblk[i] = kh[i]; }
    } else {
        for i in key.len { kblk[i] = key[i]; }
    }
    var inner: u8[>..] = [];
    for i in 64 { inner.push(kblk[i] ^ 0x36); }
    inner.append(msg);
    let ih = sha1_raw(inner[..]);
    var outer: u8[>..] = [];
    for i in 64 { outer.push(kblk[i] ^ 0x5C); }
    outer.append(ih[..]);
    let oh = sha1_raw(outer[..]);
    out.clear();
    base64::encode(out, oh[..]);
}

// ---------------------------------------------------------------------------
// 2. Pure-K CRC32C (Castagnoli 0x82F63B78) — S3 Checksum & Bitrot Guard
// ---------------------------------------------------------------------------

var g_crc32c_tbl: u32[256] = [0; 256];
var g_crc32c_ready: bool = false;

fn init_crc32c_tbl() {
    if g_crc32c_ready { return; }
    for i in 256 {
        var c: u32 = i as! u32;
        for _ in 8 {
            if (c & 1) != 0 { c = (c >> 1) ^ 0x82F63B78; } else { c = c >> 1; }
        }
        g_crc32c_tbl[i] = c;
    }
    g_crc32c_ready = true;
}

// CRC32C (Castagnoli) with 256-entry slicing table — 8x faster shard bitrot checks
fn crc32c(data: const u8[:]) -> u32 {
    if !g_crc32c_ready { init_crc32c_tbl(); }
    var crc: u32 = 0xFFFFFFFF;
    for b in data {
        crc = (crc >> 8) ^ g_crc32c_tbl[((crc ^ b) & 0xFF) as i64];
    }
    return ~crc;
}

fn crc32c_hex(data: const u8[:], out: u8[>..]&) {
    let c = crc32c(data);
    var be: u8[4] = [
        ((c >> 24) & 0xFF) as! u8,
        ((c >> 16) & 0xFF) as! u8,
        ((c >> 8) & 0xFF) as! u8,
        (c & 0xFF) as! u8,
    ];
    kboot_auth::hex_encode(be[..], out);
}

fn crc32c_b64(data: const u8[:], out: u8[>..]&) {
    let c = crc32c(data);
    var be: u8[4] = [
        ((c >> 24) & 0xFF) as! u8,
        ((c >> 16) & 0xFF) as! u8,
        ((c >> 8) & 0xFF) as! u8,
        (c & 0xFF) as! u8,
    ];
    base64::encode(out, be[..]);
}

// IEEE 802.3 CRC32 (poly 0xEDB88320) — AWS SDK default x-amz-checksum-crc32
fn crc32_ieee(data: const u8[:]) -> u32 {
    var crc: u32 = 0xFFFFFFFF;
    for b in data {
        crc = crc ^ b;
        for _ in 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc = crc >> 1;
            }
        }
    }
    return ~crc;
}

fn crc32_b64(data: const u8[:], out: u8[>..]&) {
    let c = crc32_ieee(data);
    var be: u8[4] = [
        ((c >> 24) & 0xFF) as! u8,
        ((c >> 16) & 0xFF) as! u8,
        ((c >> 8) & 0xFF) as! u8,
        (c & 0xFF) as! u8,
    ];
    base64::encode(out, be[..]);
}

// CRC64-NVME (reflected poly 0x9A6C9329AC4BC9B5) — AWS S3 x-amz-checksum-crc64nvme
fn crc64nvme(data: const u8[:]) -> u64 {
    var crc: u64 = 0xFFFFFFFFFFFFFFFF;
    for b in data {
        crc = crc ^ b;
        for _ in 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x9A6C9329AC4BC9B5;
            } else {
                crc = crc >> 1;
            }
        }
    }
    return ~crc;
}

fn crc64nvme_b64(data: const u8[:], out: u8[>..]&) {
    let c = crc64nvme(data);
    var be: u8[8] = [
        ((c >> 56) & 0xFF) as! u8,
        ((c >> 48) & 0xFF) as! u8,
        ((c >> 40) & 0xFF) as! u8,
        ((c >> 32) & 0xFF) as! u8,
        ((c >> 24) & 0xFF) as! u8,
        ((c >> 16) & 0xFF) as! u8,
        ((c >> 8) & 0xFF) as! u8,
        (c & 0xFF) as! u8,
    ];
    base64::encode(out, be[..]);
}

// ---------------------------------------------------------------------------
// 3. Calendar / ISO-8601 / RFC-1123 Date Formatting & Parsing (Pure K)
// ---------------------------------------------------------------------------

fn civil_from_days(z_in: i64, y_out: i64&, m_out: i64&, d_out: i64&) {
    let z = z_in + 719468;
    let era = if z >= 0 { z / 146097 } else { (z - 146096) / 146097 };
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    y_out = y + (if m <= 2 { 1 } else { 0 });
    m_out = m;
    d_out = d;
}

fn days_from_civil(y_in: i64, m: i64, d: i64) -> i64 {
    let y = y_in - (if m <= 2 { 1 } else { 0 });
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

fn push_2d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

fn push_4d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 1000) % 10)) as! u8);
    out.push(('0' + ((v / 100) % 10)) as! u8);
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

// Format epoch seconds as `YYYY-MM-DDTHH:MM:SS.000Z` (S3 XML timestamp)
fn format_iso8601(sec: i64, out: u8[>..]&) {
    let days = if sec >= 0 { sec / 86400 } else { (sec - 86399) / 86400 };
    let rem = sec - days * 86400;
    var y: i64 = 1970; var m: i64 = 1; var d: i64 = 1;
    civil_from_days(days, y, m, d);
    push_4d(out, y); out.push('-'); push_2d(out, m); out.push('-'); push_2d(out, d);
    out.push('T');
    push_2d(out, rem / 3600); out.push(':');
    push_2d(out, (rem % 3600) / 60); out.push(':');
    push_2d(out, rem % 60);
    out.append(".000Z");
}

// Format epoch seconds as `YYYYMMDDTHHMMSSZ` (AWS SigV4 X-Amz-Date)
fn format_amz_date(sec: i64, out: u8[>..]&) {
    let days = if sec >= 0 { sec / 86400 } else { (sec - 86399) / 86400 };
    let rem = sec - days * 86400;
    var y: i64 = 1970; var m: i64 = 1; var d: i64 = 1;
    civil_from_days(days, y, m, d);
    push_4d(out, y); push_2d(out, m); push_2d(out, d);
    out.push('T');
    push_2d(out, rem / 3600); push_2d(out, (rem % 3600) / 60); push_2d(out, rem % 60);
    out.push('Z');
}

// Format epoch seconds as RFC-1123 HTTP Date (`Sun, 13 Dec 2026 06:00:00 GMT`)
fn format_http_date(sec: i64, out: u8[>..]&) {
    let days = if sec >= 0 { sec / 86400 } else { (sec - 86399) / 86400 };
    let rem = sec - days * 86400;
    var y: i64 = 1970; var m: i64 = 1; var d: i64 = 1;
    civil_from_days(days, y, m, d);
    let wdays: const u8[:][7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let mons: const u8[:][12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    var wd = days % 7;
    if wd < 0 { wd += 7; }
    out.append(wdays[wd]);
    out.append(", ");
    push_2d(out, d);
    out.push(' ');
    out.append(mons[m - 1]);
    out.push(' ');
    push_4d(out, y);
    out.push(' ');
    push_2d(out, rem / 3600); out.push(':');
    push_2d(out, (rem % 3600) / 60); out.push(':');
    push_2d(out, rem % 60);
    out.append(" GMT");
}

fn parse_digits(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var v: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return 0, false; }
        v = v * 10 + (c - '0');
    }
    return v, true;
}

// Parse `YYYYMMDDTHHMMSSZ` or `YYYY-MM-DDTHH:MM:SS(.fff)Z` to epoch seconds.
fn parse_iso_or_amz_date(s_in: const u8[:]) -> i64, bool {
    let s = trim(s_in);
    if s.len == 16 && s[8] == 'T' && s[15] == 'Z' {
        let y, ok1 = parse_digits(s[0..4]);
        let m, ok2 = parse_digits(s[4..6]);
        let d, ok3 = parse_digits(s[6..8]);
        let hh, ok4 = parse_digits(s[9..11]);
        let mm, ok5 = parse_digits(s[11..13]);
        let ss, ok6 = parse_digits(s[13..15]);
        if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) { return 0, false; }
        if m < 1 || m > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60 { return 0, false; }
        return days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss, true;
    }
    if s.len >= 20 && s[4] == '-' && s[7] == '-' && (s[10] == 'T' || s[10] == ' ') && s[13] == ':' && s[16] == ':' {
        let y, ok1 = parse_digits(s[0..4]);
        let m, ok2 = parse_digits(s[5..7]);
        let d, ok3 = parse_digits(s[8..10]);
        let hh, ok4 = parse_digits(s[11..13]);
        let mm, ok5 = parse_digits(s[14..16]);
        let ss, ok6 = parse_digits(s[17..19]);
        if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) { return 0, false; }
        if m < 1 || m > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60 { return 0, false; }
        return days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss, true;
    }
    return 0, false;
}

// Parse ISO-8601 date for S3 Lifecycle (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS(.fff)Z`).
// Rejects compact/non-ISO strings such as `20200101`.
fn parse_lifecycle_date(s_in: const u8[:]) -> i64, bool {
    let s = trim(s_in);
    if s.len == 10 && s[4] == '-' && s[7] == '-' {
        let y, ok1 = parse_digits(s[0..4]);
        let m, ok2 = parse_digits(s[5..7]);
        let d, ok3 = parse_digits(s[8..10]);
        if !(ok1 && ok2 && ok3) || m < 1 || m > 12 || d < 1 || d > 31 { return 0, false; }
        return days_from_civil(y, m, d) * 86400, true;
    }
    if s.len >= 20 && s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':' {
        let ts, ok = parse_iso_or_amz_date(s);
        if !ok || (ts % 86400) != 0 { return 0, false; }
        return ts, true;
    }
    return 0, false;
}

fn parse_month_abbr(s: const u8[:]) -> i64 {
    if s.len != 3 { return 0; }
    let mons: const u8[:][12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    for i in 12 {
        if kboot_http::eq_fold(s, mons[i]) { return i + 1; }
    }
    return 0;
}

// Parse RFC 1123 (`Sun, 06 Nov 1994 08:49:37 GMT`), RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`),
// ANSI C asctime (`Sun Nov  6 08:49:37 1994`), or ISO-8601 into UTC epoch seconds.
fn parse_http_date(s_in: const u8[:]) -> i64, bool {
    let s = trim(s_in);
    if s.len == 0 { return 0, false; }
    let iso, iso_ok = parse_iso_or_amz_date(s);
    if iso_ok { return iso, true; }

    // RFC 1123: "Sun, 06 Nov 1994 08:49:37 GMT"
    let comma = find(s, ",");
    if comma >= 0 {
        let rest = trim(s[comma + 1..]);
        // RFC 1123: DD Mon YYYY HH:MM:SS GMT
        if rest.len >= 20 && rest[2] == ' ' && rest[6] == ' ' && rest[11] == ' ' && rest[14] == ':' && rest[17] == ':' {
            let d, okd = parse_digits(rest[0..2]);
            let m = parse_month_abbr(rest[3..6]);
            let y, oky = parse_digits(rest[7..11]);
            let hh, okh = parse_digits(rest[12..14]);
            let mm, okm = parse_digits(rest[15..17]);
            let ss, oks = parse_digits(rest[18..20]);
            if okd && m > 0 && oky && okh && okm && oks && d >= 1 && d <= 31 && hh <= 23 && mm <= 59 && ss <= 60 {
                return days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss, true;
            }
        }
        // RFC 1123 with single-digit day: D Mon YYYY HH:MM:SS GMT
        if rest.len >= 19 && rest[1] == ' ' && rest[5] == ' ' && rest[10] == ' ' && rest[13] == ':' && rest[16] == ':' {
            let d, okd = parse_digits(rest[0..1]);
            let m = parse_month_abbr(rest[2..5]);
            let y, oky = parse_digits(rest[6..10]);
            let hh, okh = parse_digits(rest[11..13]);
            let mm, okm = parse_digits(rest[14..16]);
            let ss, oks = parse_digits(rest[17..19]);
            if okd && m > 0 && oky && okh && okm && oks && d >= 1 && d <= 31 && hh <= 23 && mm <= 59 && ss <= 60 {
                return days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss, true;
            }
        }
        // RFC 850: DD-Mon-YY HH:MM:SS GMT
        if rest.len >= 18 && rest[2] == '-' && rest[6] == '-' && rest[9] == ' ' && rest[12] == ':' && rest[15] == ':' {
            let d, okd = parse_digits(rest[0..2]);
            let m = parse_month_abbr(rest[3..6]);
            let yy, oky = parse_digits(rest[7..9]);
            let hh, okh = parse_digits(rest[10..12]);
            let mm, okm = parse_digits(rest[13..15]);
            let ss, oks = parse_digits(rest[16..18]);
            if okd && m > 0 && oky && okh && okm && oks && d >= 1 && d <= 31 && hh <= 23 && mm <= 59 && ss <= 60 {
                let y = if yy >= 70 { 1900 + yy } else { 2000 + yy };
                return days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss, true;
            }
        }
        return 0, false;
    }

    // ANSI C asctime: "Sun Nov  6 08:49:37 1994" or "Sun Nov 06 08:49:37 1994"
    if s.len >= 24 && s[3] == ' ' && s[7] == ' ' && s[10] == ' ' && s[13] == ':' && s[16] == ':' && s[19] == ' ' {
        let m = parse_month_abbr(s[4..7]);
        let d_raw = trim(s[8..10]);
        let d, okd = parse_digits(d_raw);
        let hh, okh = parse_digits(s[11..13]);
        let mm, okm = parse_digits(s[14..16]);
        let ss, oks = parse_digits(s[17..19]);
        let y, oky = parse_digits(s[20..24]);
        if okd && m > 0 && oky && okh && okm && oks && d >= 1 && d <= 31 && hh <= 23 && mm <= 59 && ss <= 60 {
            return days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss, true;
        }
    }
    return 0, false;
}

// ---------------------------------------------------------------------------
// 4. AWS Signature Version 4 (Header Auth + Presigned URLs)
// ---------------------------------------------------------------------------

fn sigv4_uri_encode(s: const u8[:], encode_slash: bool, out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    for c in s {
        let unres = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if unres || (!encode_slash && c == '/') {
            out.push(c);
        } else {
            out.push('%');
            out.push(hex[(c >> 4) as i64]);
            out.push(hex[(c & 15) as i64]);
        }
    }
}

struct QueryPair {
    k: u8[..127] = "",
    v: u8[..511] = "",
}

fn lex_cmp(a: const u8[:], b: const u8[:]) -> i32 {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
    }
    if a.len < b.len { return -1; }
    if a.len > b.len { return 1; }
    return 0;
}

fn build_canonical_query(raw_query: const u8[:], exclude_key: const u8[:], out: u8[>..]&) {
    out.clear();
    if raw_query.len == 0 { return; }
    var pairs: QueryPair[>..<] = [];
    var pos: i64 = 0;
    while pos < raw_query.len {
        let amp = find(raw_query[pos..], "&");
        let end = if amp < 0 { raw_query.len } else { pos + amp };
        let part = raw_query[pos..end];
        if part.len > 0 {
            let eq = find(part, "=");
            var raw_k: u8[>..] = [];
            var raw_v: u8[>..] = [];
            if eq >= 0 {
                kboot_http::url_decode(part[..eq], raw_k, false);
                kboot_http::url_decode(part[eq + 1..], raw_v, false);
            } else {
                kboot_http::url_decode(part, raw_k, false);
            }
            if exclude_key.len == 0 || raw_k[..] != exclude_key {
                var ek: u8[>..] = [];
                var ev: u8[>..] = [];
                sigv4_uri_encode(raw_k[..], true, ek);
                sigv4_uri_encode(raw_v[..], true, ev);
                var pk: u8[..127] = "";
                var pv: u8[..511] = "";
                if ek.len > 127 { pk = ek[..127]; } else { pk = ek[..]; }
                if ev.len > 511 { pv = ev[..511]; } else { pv = ev[..]; }
                pairs.push(QueryPair { k: pk, v: pv });
            }
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    // Insertion sort by (k, v) lexicographically
    for i in 1..pairs.len {
        let cur = pairs[i];
        var j = i - 1;
        while j >= 0 {
            let ck = lex_cmp(pairs[j].k[..], cur.k[..]);
            let cmp_k = ck > 0 || (ck == 0 && lex_cmp(pairs[j].v[..], cur.v[..]) > 0);
            if !cmp_k { break; }
            pairs[j + 1] = pairs[j];
            j -= 1;
        }
        pairs[j + 1] = cur;
    }
    for i in pairs.len {
        if i > 0 { out.push('&'); }
        out.append(pairs[i].k[..]);
        out.push('=');
        out.append(pairs[i].v[..]);
    }
}

fn collapse_ws(v: const u8[:], out: u8[>..]&) {
    let t = trim(v);
    var in_sp = false;
    for c in t {
        if c == ' ' || c == '\t' {
            if !in_sp {
                out.push(' ');
                in_sp = true;
            }
        } else {
            out.push(c);
            in_sp = false;
        }
    }
}

fn sigv4_signing_key(secret_key: const u8[:], date_stamp: const u8[:],
                     region: const u8[:], service: const u8[:]) -> u8[32] {
    var k_sec: u8[>..] = [];
    k_sec.append("AWS4");
    k_sec.append(secret_key);
    let k_date = kboot_auth::hmac_sha256(k_sec[..], date_stamp);
    let k_region = kboot_auth::hmac_sha256(k_date[..], region);
    let k_service = kboot_auth::hmac_sha256(k_region[..], service);
    return kboot_auth::hmac_sha256(k_service[..], "aws4_request");
}

fn sigv4_compute_signature(secret_key: const u8[:], amz_date: const u8[:],
                           date_stamp: const u8[:], region: const u8[:], service: const u8[:],
                           method: const u8[:], raw_path: const u8[:], raw_query: const u8[:],
                           exclude_query_key: const u8[:], signed_headers: const u8[:],
                           req: const kboot_http::Request&, payload_hash: const u8[:],
                           sig_hex_out: u8[>..]&) {
    // Canonical URI: decode percent-encoding once if needed, then SigV4 URI-encode keeping '/'
    var decoded_path: u8[>..] = [];
    kboot_http::url_decode(raw_path, decoded_path, false);
    var canon_uri: u8[>..] = [];
    if decoded_path.len == 0 {
        canon_uri.push('/');
    } else {
        sigv4_uri_encode(decoded_path[..], false, canon_uri);
    }

    var canon_query: u8[>..] = [];
    build_canonical_query(raw_query, exclude_query_key, canon_query);

    // Canonical headers in exact order of SignedHeaders (already lowercase & sorted by client)
    var canon_hdrs: u8[>..] = [];
    var pos: i64 = 0;
    while pos < signed_headers.len {
        let semi = find(signed_headers[pos..], ";");
        let end = if semi < 0 { signed_headers.len } else { pos + semi };
        let hname = trim(signed_headers[pos..end]);
        if hname.len > 0 {
            let hval = kboot_http::req_header(req, hname);
            canon_hdrs.append(hname);
            canon_hdrs.push(':');
            collapse_ws(hval, canon_hdrs);
            canon_hdrs.push('\n');
        }
        if semi < 0 { break; }
        pos = end + 1;
    }

    var canon_req: u8[>..] = [];
    canon_req.append(method); canon_req.push('\n');
    canon_req.append(canon_uri[..]); canon_req.push('\n');
    canon_req.append(canon_query[..]); canon_req.push('\n');
    canon_req.append(canon_hdrs[..]); canon_req.push('\n');
    canon_req.append(signed_headers); canon_req.push('\n');
    canon_req.append(payload_hash);

    var creq_hash: u8[>..] = [];
    sha256_hex(canon_req[..], creq_hash);

    var sts: u8[>..] = [];
    format(sts, "AWS4-HMAC-SHA256\n", amz_date, "\n", date_stamp, "/", region, "/", service, "/aws4_request\n", creq_hash[..]);

    let skey = sigv4_signing_key(secret_key, date_stamp, region, service);
    let sig_raw = kboot_auth::hmac_sha256(skey[..], sts[..]);
    sig_hex_out.clear();
    kboot_auth::hex_encode(sig_raw[..], sig_hex_out);
}

struct SigV4Parsed {
    valid: bool = false,
    is_presigned: bool = false,
    access_key: u8[..63] = "",
    date_stamp: u8[..15] = "",
    region: u8[..31] = "",
    service: u8[..31] = "",
    amz_date: u8[..31] = "",
    signed_headers: u8[..1023] = "",
    signature: u8[..127] = "",
    expires_sec: i64 = 0,
}

fn parse_credential_scope(cred: const u8[:], out: SigV4Parsed&) -> bool {
    let s1 = find(cred, "/");
    if s1 <= 0 { return false; }
    let r1 = cred[s1 + 1..];
    let s2 = find(r1, "/");
    if s2 <= 0 { return false; }
    let r2 = r1[s2 + 1..];
    let s3 = find(r2, "/");
    if s3 <= 0 { return false; }
    let r3 = r2[s3 + 1..];
    let s4 = find(r3, "/");
    if s4 <= 0 { return false; }
    if r3[s4 + 1..] != "aws4_request" { return false; }

    let ak = cred[..s1];
    let ds = r1[..s2];
    let reg = r2[..s3];
    let svc = r3[..s4];
    if ak.len > 63 || ds.len != 8 || reg.len > 31 || svc.len > 31 { return false; }
    out.access_key = ak;
    out.date_stamp = ds;
    out.region = reg;
    out.service = svc;
    return true;
}

// Parse SigV4 Authorization header or Presigned URL query parameters.
fn parse_sigv4_request(req: const kboot_http::Request&) -> SigV4Parsed {
    var p = SigV4Parsed { .. };

    // 1. Check Presigned URL query parameters first
    var q_alg: u8[>..] = [];
    if kboot_http::req_query(req, "X-Amz-Algorithm", q_alg) && q_alg[..] == "AWS4-HMAC-SHA256" {
        var q_cred: u8[>..] = [];
        var q_date: u8[>..] = [];
        var q_exp: u8[>..] = [];
        var q_sh: u8[>..] = [];
        var q_sig: u8[>..] = [];
        if !kboot_http::req_query(req, "X-Amz-Credential", q_cred) { return p; }
        if !kboot_http::req_query(req, "X-Amz-Date", q_date) { return p; }
        if !kboot_http::req_query(req, "X-Amz-Expires", q_exp) { return p; }
        if !kboot_http::req_query(req, "X-Amz-SignedHeaders", q_sh) { return p; }
        if !kboot_http::req_query(req, "X-Amz-Signature", q_sig) { return p; }
        if !parse_credential_scope(q_cred[..], p) { return p; }
        let exp, ok = parse_int(q_exp[..], 10);
        if !ok || exp < 1 || exp > 604800 { return p; }
        if q_date.len > 31 || q_sh.len > 1023 || q_sig.len > 127 { return p; }
        p.is_presigned = true;
        p.amz_date = q_date[..];
        p.signed_headers = q_sh[..];
        p.signature = q_sig[..];
        p.expires_sec = exp;
        p.valid = true;
        return p;
    }

    // 2. Check Authorization: AWS4-HMAC-SHA256 ... (reconstruct >511B overflow tail if present)
    var auth_full: u8[>..] = [];
    auth_full.append(trim(kboot_http::req_header(req, "Authorization")));
    let auth_ovf = kboot_http::req_header(req, "__ovf_Authorization");
    if auth_ovf.len > 0 { auth_full.append(auth_ovf); }
    let auth = trim(auth_full[..]);
    if !starts_with(auth, "AWS4-HMAC-SHA256 ") { return p; }
    let rest = trim(auth[17..]);
    var pos: i64 = 0;
    var has_cred = false;
    var has_sh = false;
    var has_sig = false;
    while pos < rest.len {
        let comma = find(rest[pos..], ",");
        let end = if comma < 0 { rest.len } else { pos + comma };
        let tok = trim(rest[pos..end]);
        if starts_with(tok, "Credential=") {
            has_cred = parse_credential_scope(tok[11..], p);
        } else if starts_with(tok, "SignedHeaders=") {
            let sh = tok[14..];
            if sh.len > 0 && sh.len <= 1023 {
                p.signed_headers = sh;
                has_sh = true;
            }
        } else if starts_with(tok, "Signature=") {
            let sg = tok[10..];
            if sg.len == 64 {
                p.signature = sg;
                has_sig = true;
            }
        }
        if comma < 0 { break; }
        pos = end + 1;
    }
    if !(has_cred && has_sh && has_sig) { return p; }
    let amz_d = trim(kboot_http::req_header(req, "x-amz-date"));
    if amz_d.len != 16 { return p; }
    p.amz_date = amz_d;
    p.valid = true;
    return p;
}

// Verify a parsed SigV4 request (header or presigned) against `secret_key` at `now_sec`.
fn verify_sigv4(req: const kboot_http::Request&, parsed: const SigV4Parsed&,
                secret_key: const u8[:], now_sec: i64) -> bool {
    if !parsed.valid { return false; }
    let req_ts, ts_ok = parse_iso_or_amz_date(parsed.amz_date[..]);
    if !ts_ok { return false; }

    if parsed.is_presigned {
        // Presigned URL expiry enforcement
        if now_sec > req_ts + parsed.expires_sec { return false; }
        if req_ts > now_sec + 900 { return false; }
    } else {
        // Allow +-15 minute clock skew per AWS SigV4 specification
        let skew = if now_sec >= req_ts { now_sec - req_ts } else { req_ts - now_sec };
        if skew > 900 { return false; }
    }

    // Extract raw path & query directly from req.raw_target so URI encoding is preserved accurately
    let tgt = req.raw_target[..];
    let qm = find(tgt, "?");
    let raw_path = if qm >= 0 { tgt[..qm] } else { tgt };
    let raw_query = if qm >= 0 { tgt[qm + 1..] } else { "" };

    var payload_hash: u8[>..] = [];
    if parsed.is_presigned {
        payload_hash.append("UNSIGNED-PAYLOAD");
    } else {
        let hdr_sha = trim(kboot_http::req_header(req, "x-amz-content-sha256"));
        if hdr_sha.len > 0 {
            if hdr_sha != "UNSIGNED-PAYLOAD" && !starts_with(hdr_sha, "STREAMING-") {
                var actual_sha: u8[>..] = [];
                sha256_hex(req.body[..], actual_sha);
                if !kboot_auth::ct_eq(hdr_sha, actual_sha[..]) {
                    return false;
                }
            }
            payload_hash.append(hdr_sha);
        } else {
            sha256_hex(req.body[..], payload_hash);
        }
    }

    var expected_sig: u8[>..] = [];
    let excl: const u8[:] = if parsed.is_presigned { "X-Amz-Signature" } else { "" };
    sigv4_compute_signature(
        secret_key, parsed.amz_date[..], parsed.date_stamp[..],
        parsed.region[..], parsed.service[..],
        req.method[..], raw_path, raw_query, excl,
        parsed.signed_headers[..], req, payload_hash[..], expected_sig
    );
    return kboot_auth::ct_eq(parsed.signature[..], expected_sig[..]);
}
