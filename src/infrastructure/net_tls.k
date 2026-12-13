// Infrastructure Layer: 100% Pure-K ECDSA P-256 X.509v3 PKI, TLS 1.3 Server,
// S3-Grade HTTP/1.1 Framing (HEAD, binary bodies, Expect: 100-continue, chunked & aws-chunked),
// Crash-Consistent SQLite Online Snapshot (`VACUUM INTO`), and POSIX helpers.
// Zero C files, zero OpenSSL dependency.

namespace net_tls;

import std;
import os;
import net;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import crypto_tls;

let MAX_BODY_BYTES: i64 = 268435456; // 256 MiB per single HTTP part (streaming multipart supports unlimited object sizes)

// ---------------------------------------------------------------------------
// 1. OS Signals, Filesystem & Online SQLite Snapshot (`VACUUM INTO`)
// ---------------------------------------------------------------------------

fn install_signals() {
    install_cancel_handlers();
}

fn shutdown_requested() -> bool {
    return is_cancelled();
}

fn mkdir_p(path: const u8[:]) -> bool {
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

fn sqlite_snapshot(src_db: const u8[:], dst_file: const u8[:]) -> kboot_ddd::DomainError {
    if src_db.len == 0 || dst_file.len == 0 {
        return kboot_ddd::err_validation("snapshot", "source and destination paths required");
    }
    if dst_file == src_db || find(dst_file, "..") >= 0 {
        return kboot_ddd::err_validation("snapshot", "invalid or unsafe snapshot destination path");
    }
    for c in dst_file {
        if c == 0 || c == '\r' || c == '\n' {
            return kboot_ddd::err_validation("snapshot", "control characters not allowed in snapshot path");
        }
    }
    if !file_exists(src_db) {
        return kboot_ddd::err_infra("snapshot_failed", "source metadata database does not exist");
    }
    let _ = delete_file(dst_file);
    var db, oerr = kboot_orm::db_open_sqlite(src_db);
    if kboot_ddd::is_err(oerr) {
        return kboot_ddd::err_infra("snapshot_failed", "failed opening source metadata db");
    }
    defer kboot_orm::db_close(db);

    var sql: u8[>..] = [];
    sql.append("VACUUM INTO '");
    for c in dst_file {
        if c == '\'' { sql.push('\''); }
        sql.push(c);
    }
    sql.push('\'');
    let eerr = kboot_orm::db_exec(db, sql[..]);
    if kboot_ddd::is_err(eerr) {
        return kboot_ddd::err_infra("snapshot_failed", "SQLite VACUUM INTO snapshot failed");
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 2. Pure-K ECDSA P-256 X.509v3 PKI Bootstrap (Zero OpenSSL)
// ---------------------------------------------------------------------------

fn pem_encode(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    var b64: u8[>..] = [];
    base64::encode(b64, der);
    out.append("-----BEGIN "); out.append(label); out.append("-----\n");
    var pos: i64 = 0;
    while pos < b64.len {
        let take = if b64.len - pos > 64 { 64 } else { b64.len - pos };
        out.append(b64[pos..pos + take]);
        out.push('\n');
        pos += take;
    }
    out.append("-----END "); out.append(label); out.append("-----\n");
}

fn pem_decode(pem: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let start = find(pem, "-----BEGIN ");
    if start < 0 { return false; }
    let hdr_end = find(pem[start..], "\n");
    if hdr_end < 0 { return false; }
    let body_start = start + hdr_end + 1;
    let footer = find(pem[body_start..], "-----END ");
    if footer < 0 { return false; }
    var clean: u8[>..] = [];
    for i in footer {
        let c = pem[body_start + i];
        if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
            clean.push(c);
        }
    }
    return base64::decode(out, clean[..]) && out.len > 0;
}

fn der_len(out: u8[>..]&, n: i64) {
    if n < 128 {
        out.push(n as! u8);
    } else if n < 256 {
        out.push(0x81); out.push(n as! u8);
    } else {
        out.push(0x82); out.push(((n >> 8) & 0xff) as! u8); out.push((n & 0xff) as! u8);
    }
}

fn der_wrap(tag: u8, body: const u8[:], out: u8[>..]&) {
    out.push(tag);
    der_len(out, body.len);
    out.append(body);
}

fn der_rdn(oid_bytes: const u8[:], val: const u8[:], out: u8[>..]&) {
    var atv_body: u8[>..] = [];
    der_wrap(0x06, oid_bytes, atv_body);
    der_wrap(0x0c, val, atv_body);
    var atv: u8[>..] = [];
    der_wrap(0x30, atv_body[..], atv);
    der_wrap(0x31, atv[..], out);
}

fn der_name(cn: const u8[:], out: u8[>..]&) {
    var body: u8[>..] = [];
    let oid_cn: u8[3] = [0x55, 0x04, 0x03];
    der_rdn(oid_cn[..], cn, body);
    der_wrap(0x30, body[..], out);
}

fn der_ext(oid_bytes: const u8[:], critical: bool, val_bytes: const u8[:], out: u8[>..]&) {
    var body: u8[>..] = [];
    der_wrap(0x06, oid_bytes, body);
    if critical {
        let ctrue: u8[3] = [0x01, 0x01, 0xff];
        body.append(ctrue[..]);
    }
    der_wrap(0x04, val_bytes, body);
    der_wrap(0x30, body[..], out);
}

fn build_x509_p256(subj_cn: const u8[:], issuer_cn: const u8[:],
                   subj_pub65: const u8[:], signer_sec1: const u8[:],
                   is_ca: bool, out_der: u8[>..]&) -> bool {
    out_der.clear();
    if subj_pub65.len != 65 || signer_sec1.len != 121 { return false; }

    var tbs_body: u8[>..] = [];
    let v3: u8[5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
    tbs_body.append(v3[..]);

    var ser_raw: u8[8] = [0; 8];
    if !random_bytes(ser_raw[..]) { return false; }
    ser_raw[0] = (ser_raw[0] & 0x7f) | 0x01;
    der_wrap(0x02, ser_raw[..], tbs_body);

    let sig_alg: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    tbs_body.append(sig_alg[..]);
    der_name(issuer_cn, tbs_body);

    var val_body: u8[>..] = [];
    der_wrap(0x17, "250101000000Z", val_body);
    der_wrap(0x17, "361231235959Z", val_body);
    der_wrap(0x30, val_body[..], tbs_body);

    der_name(subj_cn, tbs_body);
    let spki_hdr: u8[26] = [
        0x30, 0x59, 0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    ];
    tbs_body.append(spki_hdr[..]);
    tbs_body.append(subj_pub65);

    var exts_body: u8[>..] = [];
    let oid_bc: u8[3]  = [0x55, 0x1d, 0x13];
    let oid_ku: u8[3]  = [0x55, 0x1d, 0x0f];
    let oid_eku: u8[3] = [0x55, 0x1d, 0x25];
    let oid_san: u8[3] = [0x55, 0x1d, 0x11];
    let oid_ski: u8[3] = [0x55, 0x1d, 0x0e];
    let oid_aki: u8[3] = [0x55, 0x1d, 0x23];

    // RFC 5280 §4.2.1.1/4.2.1.2 SKI & AKI (required by OpenSSL 3.5 / Python 3.14 VERIFY_X509_STRICT)
    let subj_hash = kboot_auth::sha256(subj_pub65);
    var ski_val: u8[>..] = [];
    der_wrap(0x04, subj_hash[..20], ski_val);
    der_ext(oid_ski[..], false, ski_val[..], exts_body);

    let iss_hash = kboot_auth::sha256(signer_sec1[56..121]);
    var aki_inner: u8[>..] = [];
    der_wrap(0x80, iss_hash[..20], aki_inner);
    var aki_val: u8[>..] = [];
    der_wrap(0x30, aki_inner[..], aki_val);
    der_ext(oid_aki[..], false, aki_val[..], exts_body);

    if is_ca {
        let bc_ca: u8[5] = [0x30, 0x03, 0x01, 0x01, 0xff];
        der_ext(oid_bc[..], true, bc_ca[..], exts_body);
        let ku_ca: u8[4] = [0x03, 0x02, 0x01, 0x06];
        der_ext(oid_ku[..], true, ku_ca[..], exts_body);
    } else {
        let bc_leaf: u8[2] = [0x30, 0x00];
        der_ext(oid_bc[..], true, bc_leaf[..], exts_body);
        let ku_leaf: u8[4] = [0x03, 0x02, 0x07, 0x80];
        der_ext(oid_ku[..], true, ku_leaf[..], exts_body);
        // EKU: serverAuth (1.3.6.1.5.5.7.3.1) + clientAuth (1.3.6.1.5.5.7.3.2) for full mTLS 1.3
        let eku_both: u8[22] = [
            0x30, 0x14,
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02,
        ];
        der_ext(oid_eku[..], false, eku_both[..], exts_body);
        var san_list: u8[>..] = [];
        der_wrap(0x82, "localhost", san_list);
        der_wrap(0x82, "kfs.local", san_list);
        let ip127: u8[4] = [127, 0, 0, 1];
        der_wrap(0x87, ip127[..], san_list);
        // Optional comma-separated extra DNS/IPv4 SANs via KFS_TLS_SAN env var (for multi-VM mTLS clusters)
        var extra_sans_buf: u8[>..] = [];
        let _ = env("KFS_TLS_SAN", extra_sans_buf);
        let extra_sans = extra_sans_buf[..];
        var sp: i64 = 0;
        while sp < extra_sans.len {
            let cm = find(extra_sans[sp..], ",");
            let se = if cm < 0 { extra_sans.len } else { sp + cm };
            let item = trim(extra_sans[sp..se]);
            if item.len > 0 && item.len <= 253 {
                // Parse IPv4 a.b.c.d -> tag 0x87, else DNS -> tag 0x82
                var octs: u8[4] = [0; 4];
                var oi: i64 = 0;
                var op: i64 = 0;
                var is_ip = true;
                while op < item.len && oi < 4 {
                    let dot = find(item[op..], ".");
                    let oe = if dot < 0 { item.len } else { op + dot };
                    let v, ok = parse_int(item[op..oe], 10);
                    if !ok || v < 0 || v > 255 { is_ip = false; break; }
                    octs[oi] = v as! u8;
                    oi += 1;
                    if dot < 0 { op = item.len; break; }
                    op = oe + 1;
                }
                if is_ip && oi == 4 && op == item.len {
                    der_wrap(0x87, octs[..], san_list);
                } else {
                    der_wrap(0x82, item, san_list);
                }
            }
            if cm < 0 { break; }
            sp = se + 1;
        }
        var san_seq: u8[>..] = [];
        der_wrap(0x30, san_list[..], san_seq);
        der_ext(oid_san[..], false, san_seq[..], exts_body);
    }
    var exts_seq: u8[>..] = [];
    der_wrap(0x30, exts_body[..], exts_seq);
    der_wrap(0xa3, exts_seq[..], tbs_body);

    var tbs_der: u8[>..] = [];
    der_wrap(0x30, tbs_body[..], tbs_der);

    var sig_der: u8[>..] = [];
    if !crypto_tls::ecdsa_sign_p256(signer_sec1[7..39], signer_sec1[56..121], tbs_der[..], sig_der) {
        return false;
    }
    var cert_body: u8[>..] = [];
    cert_body.append(tbs_der[..]);
    cert_body.append(sig_alg[..]);
    var sig_bits: u8[>..] = [];
    sig_bits.push(0);
    sig_bits.append(sig_der[..]);
    der_wrap(0x03, sig_bits[..], cert_body);
    der_wrap(0x30, cert_body[..], out_der);
    return true;
}

fn ensure_pki(tls_dir: const u8[:]) -> kboot_ddd::DomainError {
    let _ = mkdir_p(tls_dir);
    let ca_crt_p = str(tls_dir, "/ca.crt");
    let ca_key_p = str(tls_dir, "/ca.key");
    let srv_crt_p = str(tls_dir, "/server.crt");
    let srv_key_p = str(tls_dir, "/server.key");

    var ca_key_der: u8[>..] = [];
    var have_ca = false;
    if file_exists(ca_crt_p[..]) && file_exists(ca_key_p[..]) {
        var kp: u8[>..] = [];
        if read_file(ca_key_p[..], kp) && pem_decode(kp[..], ca_key_der) && ca_key_der.len == 121 {
            have_ca = true;
        }
    }
    if !have_ca {
        var ca_sec1: u8[121] = [0; 121];
        if !crypto_tls::ecdsa_generate_sec1(ca_sec1[..]) {
            return kboot_ddd::err_infra("pki", "failed generating ECDSA P-256 CA key");
        }
        var ca_der: u8[>..] = [];
        if !build_x509_p256("kfs-ca", "kfs-ca", ca_sec1[56..121], ca_sec1[..], true, ca_der) {
            return kboot_ddd::err_infra("pki", "failed signing CA cert");
        }
        var cp: u8[>..] = []; var kp: u8[>..] = [];
        pem_encode("CERTIFICATE", ca_der[..], cp);
        pem_encode("EC PRIVATE KEY", ca_sec1[..], kp);
        if !write_file(ca_crt_p[..], cp[..]) || !write_file(ca_key_p[..], "") {
            return kboot_ddd::err_infra("pki", "failed writing CA PEM");
        }
        let _ = chmod(ca_key_p[..], 384);
        if !write_file(ca_key_p[..], kp[..]) {
            return kboot_ddd::err_infra("pki", "failed writing CA key PEM");
        }
        let _ = chmod(ca_key_p[..], 384);
        ca_key_der.clear();
        ca_key_der.append(ca_sec1[..]);
    }

    if !file_exists(srv_crt_p[..]) || !file_exists(srv_key_p[..]) {
        var srv_sec1: u8[121] = [0; 121];
        if !crypto_tls::ecdsa_generate_sec1(srv_sec1[..]) {
            return kboot_ddd::err_infra("pki", "failed generating server ECDSA P-256 key");
        }
        var srv_der: u8[>..] = [];
        if !build_x509_p256("kfs-server", "kfs-ca", srv_sec1[56..121], ca_key_der[..], false, srv_der) {
            return kboot_ddd::err_infra("pki", "failed signing server leaf cert");
        }
        var cp: u8[>..] = []; var kp: u8[>..] = [];
        pem_encode("CERTIFICATE", srv_der[..], cp);
        pem_encode("EC PRIVATE KEY", srv_sec1[..], kp);
        if !write_file(srv_crt_p[..], cp[..]) || !write_file(srv_key_p[..], "") {
            return kboot_ddd::err_infra("pki", "failed writing server PEM");
        }
        let _ = chmod(srv_key_p[..], 384);
        if !write_file(srv_key_p[..], kp[..]) {
            return kboot_ddd::err_infra("pki", "failed writing server key PEM");
        }
        let _ = chmod(srv_key_p[..], 384);
    }
    return kboot_ddd::ok_err();
}

fn load_pki_der(tls_dir: const u8[:], ca_der: u8[>..]&, srv_der: u8[>..]&, srv_key: u8[>..]&) -> bool {
    var ca_p: u8[>..] = []; var sc_p: u8[>..] = []; var sk_p: u8[>..] = [];
    if !read_file(str(tls_dir, "/ca.crt")[..], ca_p) { return false; }
    if !read_file(str(tls_dir, "/server.crt")[..], sc_p) { return false; }
    if !read_file(str(tls_dir, "/server.key")[..], sk_p) { return false; }
    return pem_decode(ca_p[..], ca_der) && pem_decode(sc_p[..], srv_der) &&
           pem_decode(sk_p[..], srv_key) && srv_key.len == 121;
}

// ---------------------------------------------------------------------------
// 3. S3-Grade HTTP/1.1 Framing (HEAD, Binary, Expect: 100-continue, Chunked)
// ---------------------------------------------------------------------------

fn find_crlfcrlf(buf: const u8[:]) -> i64 {
    if buf.len < 4 { return -1; }
    for i in buf.len - 3 {
        if buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
            return i;
        }
    }
    return -1;
}

fn ci_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i]; var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca += 32; }
        if cb >= 'A' && cb <= 'Z' { cb += 32; }
        if ca != cb { return false; }
    }
    return true;
}

// Decode AWS `aws-chunked` body framing (`<hex-size>;chunk-signature=...\r\n<data>\r\n...0;...\r\n\r\n`)
fn decode_aws_chunked(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < raw.len {
        let nl = find(raw[p..], "\r\n");
        if nl < 0 || nl > 1024 { return false; }
        var hdr = trim(raw[p..p + nl]);
        let semi = find(hdr, ";");
        if semi >= 0 { hdr = trim(hdr[..semi]); }
        if hdr.len == 0 || hdr.len > 16 { return false; }
        let sz, ok = parse_int(hdr, 16);
        if !ok || sz < 0 || sz > MAX_BODY_BYTES { return false; }
        p += nl + 2;
        if sz == 0 { return true; }
        if raw.len - p < 2 || sz > raw.len - p - 2 { return false; }
        if raw[p + sz] != '\r' || raw[p + sz + 1] != '\n' { return false; }
        if out.len > MAX_BODY_BYTES - sz { return false; }
        out.append(raw[p..p + sz]);
        p += sz + 2;
    }
    return false;
}

// Check whether headers in `buf` request `Expect: 100-continue` before full body has arrived.
fn needs_100_continue(buf: const u8[:]) -> bool {
    let hdr_end = find_crlfcrlf(buf);
    if hdr_end < 0 { return false; }
    let hdrs = buf[..hdr_end];
    return kboot_http::find_fold(hdrs, "expect: 100-continue") >= 0;
}

// Parse one HTTP/1.1 request from `buf`.
// Returns: 1 = complete request parsed, 0 = need more bytes, -1 = malformed, -2 = payload too large.
fn try_parse_http_request(buf: u8[>..]&, req: kboot_http::Request&, want_close: bool&) -> i32 {
    let hdr_end = find_crlfcrlf(buf[..]);
    if hdr_end < 0 {
        return if buf.len > 65536 { -1 } else { 0 };
    }
    let hdr_block = buf[..hdr_end];
    let first_nl = find(hdr_block, "\r\n");
    let req_line = if first_nl >= 0 { hdr_block[..first_nl] } else { hdr_block };
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return -1; }
    let rest1 = req_line[sp1 + 1..];
    let sp2 = find(rest1, " ");
    if sp2 <= 0 { return -1; }
    let method = req_line[..sp1];
    let raw_target = rest1[..sp2];

    var clen: i64 = 0;
    var has_clen = false;
    var is_chunked = false;
    var is_aws_chunked = false;
    want_close = false;

    var hpos: i64 = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
    while hpos < hdr_end {
        let rel_nl = find(hdr_block[hpos..], "\r\n");
        let lend = if rel_nl < 0 { hdr_end } else { hpos + rel_nl };
        let line = hdr_block[hpos..lend];
        // Reject bare CR or LF inside header line (prevents HTTP Request Smuggling & Response Splitting)
        for ch in line {
            if ch == '\r' || ch == '\n' || ch == 0 { return -1; }
        }
        let col = find(line, ":");
        if col <= 0 { return -1; }
        let k = trim(line[..col]);
        let v = trim(line[col + 1..]);
        if ci_eq(k, "content-length") {
            let n, ok = parse_int(v, 10);
            if !ok || n < 0 { return -1; }
            if has_clen && n != clen { return -1; }
            has_clen = true;
            clen = n;
        } else if ci_eq(k, "transfer-encoding") && kboot_http::find_fold(v, "chunked") >= 0 {
            is_chunked = true;
        } else if ci_eq(k, "content-encoding") && kboot_http::find_fold(v, "aws-chunked") >= 0 {
            is_aws_chunked = true;
        } else if ci_eq(k, "x-amz-content-sha256") && starts_with(v, "STREAMING-") {
            is_aws_chunked = true;
        } else if ci_eq(k, "connection") && ci_eq(v, "close") {
            want_close = true;
        }
        hpos = if rel_nl < 0 { hdr_end } else { lend + 2 };
    }

    // RFC 9112 §6.3: Reject messages containing both Transfer-Encoding and Content-Length (smuggling defense)
    if is_chunked && has_clen { return -1; }
    if clen > MAX_BODY_BYTES { return -2; }
    let body_start = hdr_end + 4;
    var consumed: i64 = 0;
    var body_bytes: u8[>..] = [];

    if is_chunked {
        if buf.len > MAX_BODY_BYTES + 65536 { return -2; }
        var cp = body_start;
        var done_chunks = false;
        while cp < buf.len {
            let nl = find(buf[cp..], "\r\n");
            if nl < 0 {
                return if buf.len - cp > 4096 { -1 } else { 0 };
            }
            if nl > 4096 { return -1; }
            var hex_s = trim(buf[cp..cp + nl]);
            let semi = find(hex_s, ";");
            if semi >= 0 { hex_s = trim(hex_s[..semi]); }
            if hex_s.len == 0 || hex_s.len > 16 { return -1; }
            let sz, ok = parse_int(hex_s, 16);
            if !ok || sz < 0 { return -1; }
            if sz > MAX_BODY_BYTES || body_bytes.len > MAX_BODY_BYTES - sz { return -2; }
            cp += nl + 2;
            if sz == 0 {
                // Consume bounded HTTP/1.1 chunked trailers (e.g. boto3 x-amz-checksum-crc32) up to empty CRLF
                let trailer_start = cp;
                while true {
                    let tnl = find(buf[cp..], "\r\n");
                    if tnl < 0 {
                        return if buf.len - trailer_start > 16384 { -1 } else { 0 };
                    }
                    cp += tnl + 2;
                    if cp - trailer_start > 16384 { return -1; }
                    if tnl == 0 { break; }
                }
                consumed = cp;
                done_chunks = true;
                break;
            }
            if buf.len - cp < 2 || sz > buf.len - cp - 2 { return 0; }
            if buf[cp + sz] != '\r' || buf[cp + sz + 1] != '\n' { return -1; }
            body_bytes.append(buf[cp..cp + sz]);
            cp += sz + 2;
        }
        if !done_chunks { return 0; }
        if is_aws_chunked && body_bytes.len > 0 {
            var decoded: u8[>..] = [];
            if !decode_aws_chunked(body_bytes[..], decoded) { return -1; }
            body_bytes.clear();
            body_bytes.append(decoded[..]);
        }
    } else {
        if buf.len - body_start < clen { return 0; }
        if clen > 0 {
            if is_aws_chunked {
                var decoded: u8[>..] = [];
                if !decode_aws_chunked(buf[body_start..body_start + clen], decoded) { return -1; }
                body_bytes.append(decoded[..]);
            } else {
                body_bytes.append(buf[body_start..body_start + clen]);
            }
        }
        consumed = body_start + clen;
    }

    kboot_http::req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(raw_target, 1023);
    let qm = find(raw_target, "?");
    let raw_path = if qm >= 0 { raw_target[..qm] } else { raw_target };
    if find(raw_path, "%") < 0 {
        req.path = kboot_ddd::clip(raw_path, 511);
    } else {
        var dec_p: u8[>..] = [];
        kboot_http::url_decode(raw_path, dec_p, false);
        req.path = kboot_ddd::clip(dec_p[..], 511);
    }
    req.query = if qm >= 0 { kboot_ddd::clip(raw_target[qm + 1..], 511) } else { "" };

    hpos = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
    while hpos < hdr_end {
        var lend = hpos;
        while lend < hdr_end && hdr_block[lend] != '\r' { lend += 1; }
        let line = hdr_block[hpos..lend];
        let col = find(line, ":");
        if col > 0 {
            let k = trim(line[..col]);
            let v = trim(line[col + 1..]);
            req.headers.push(kboot_http::HeaderKV {
                name: kboot_ddd::clip(k, 63),
                value: kboot_ddd::clip(v, 511),
            });
            if v.len > 511 {
                var ovf_name: u8[>..] = [];
                format(ovf_name, "__ovf_", k);
                req.headers.push(kboot_http::HeaderKV {
                    name: kboot_ddd::clip(ovf_name[..], 63),
                    value: kboot_ddd::clip(v[511..], 511),
                });
            }
        }
        hpos = lend + 2;
    }
    req.body.append(body_bytes[..]);

    // Shift remaining pipelined bytes to front of buffer
    let rem = buf.len - consumed;
    if rem > 0 {
        for i in rem { buf[i] = buf[consumed + i]; }
        buf.resize(rem);
    } else {
        buf.clear();
    }
    return 1;
}

fn s3_status_reason(status: i32) -> const u8[:] {
    if status == 200 { return "OK"; }
    if status == 201 { return "Created"; }
    if status == 204 { return "No Content"; }
    if status == 206 { return "Partial Content"; }
    if status == 304 { return "Not Modified"; }
    if status == 400 { return "Bad Request"; }
    if status == 401 { return "Unauthorized"; }
    if status == 403 { return "Forbidden"; }
    if status == 404 { return "Not Found"; }
    if status == 405 { return "Method Not Allowed"; }
    if status == 409 { return "Conflict"; }
    if status == 411 { return "Length Required"; }
    if status == 412 { return "Precondition Failed"; }
    if status == 413 { return "Payload Too Large"; }
    if status == 416 { return "Range Not Satisfiable"; }
    if status == 500 { return "Internal Server Error"; }
    if status == 501 { return "Not Implemented"; }
    if status == 503 { return "Service Unavailable"; }
    if status == 507 { return "Insufficient Storage"; }
    return "OK";
}

fn append_header_safe(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c != '\r' && c != '\n' && c != 0 { out.push(c); }
    }
}

// Format HTTP/1.1 response cleanly, respecting HEAD (preserve explicit Content-Length header & send zero body bytes).
fn format_http_response(is_head: bool, resp: const kboot_http::Response&, keep_alive: bool, out: u8[>..]&) {
    out.clear();
    format(out, "HTTP/1.1 ", resp.status, " ", s3_status_reason(resp.status), "\r\n");
    out.append("Server: KFS/1.0\r\n");

    var has_cl = false;
    var has_ct = false;
    for i in resp.headers.len {
        let h = resp.headers[i];
        if ci_eq(h.name[..], "content-length") { has_cl = true; }
        if ci_eq(h.name[..], "content-type") { has_ct = true; }
        append_header_safe(out, h.name[..]);
        out.append(": ");
        append_header_safe(out, h.value[..]);
        out.append("\r\n");
    }
    if !has_ct && resp.content_type.len > 0 && resp.status != 204 && resp.status != 304 {
        out.append("Content-Type: ");
        append_header_safe(out, resp.content_type[..]);
        out.append("\r\n");
    }
    if !has_cl && resp.status != 204 && resp.status != 304 {
        format(out, "Content-Length: ", resp.body.len, "\r\n");
    }
    if keep_alive {
        out.append("Connection: keep-alive\r\n\r\n");
    } else {
        out.append("Connection: close\r\n\r\n");
    }
    if !is_head && resp.status != 204 && resp.status != 304 && resp.body.len > 0 {
        out.append(resp.body[..]);
    }
}
