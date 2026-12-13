namespace crypto_x509;

import std;
import .crypto_ecdsa;

// SHA-512 constants use the fractional roots of consecutive primes.
let K512: u64[80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0xfc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x6ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x6f067aa72176fba, 0xa637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817];
fn sha512(data: const u8[:]) -> u8[64] {
    var h: u64[8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
       0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
    var msg = str(data); msg.push(128); while msg.len % 128 != 112 { msg.push(0); }
    for _ in 8 { msg.push(0); }
    for j in 8 { msg.push(((data.len * 8) >> (8 * (7 - j))) as! u8); }
    for chunk in msg.len / 128 {
        var w: u64[80] = [0; 80]; for i in 128 { w[i / 8] = (w[i / 8] << 8) | msg[chunk * 128 + i]; }
        for i in 16..80 { let x = w[i - 15]; let y = w[i - 2];
            w[i] = w[i - 16] + (rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7)) + w[i - 7] + (rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6)); }
        var v = h;
        for i in 80 {
            let e = v[4]; let a = v[0];
            let t = v[7] + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & v[5]) ^ ((~e) & v[6])) + K512[i] + w[i];
            let u = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
            for j in 7 { v[7 - j] = v[6 - j]; } v[4] += t; v[0] = t + u; }
        for i in 8 { h[i] += v[i]; } }
    var out: u8[64] = [0; 64]; for i in 64 { out[i] = (h[i / 8] >> (8 * (7 - i % 8))) as! u8; } return out;
}

// Edwards25519 in extended coordinates, radix 2^15.
struct Field { a: i64[17] = [0; 17] }
struct Point { x: Field, y: Field, z: Field, t: Field }
let ZERO = Field { .. };
let ONE = Field { [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
let D = Field { [30883, 9906, 14120, 12122, 2743, 10299, 4944, 14341, 6144, 29649, 26077, 14851, 14540, 32718, 2779, 13943, 20995] };
let SQRT_M1 = Field { [8368, 5149, 27805, 10096, 18316, 9724, 427, 8588, 10031, 30639, 25847, 26628, 12980, 15329, 5104, 4672, 11139] };
let ORDER: u8[32] = [237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16];
let BASE:  u8[32] = [88, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102];
fn reduce_field(v: Field) -> Field {
    var b = v;
    for pass in 3 {
        for i in 16 { b.a[i + 1] += b.a[i] >> 15; b.a[i] &= 32767; }
        b.a[0] += 19 * (b.a[16] >> 15); b.a[16] &= 32767; }
    var high = b.a[0] >= 32749; for j in 1..17 { if b.a[j] != 32767 { high = false; } }
    if high { let n = b.a[0] - 32749; b = ZERO; b.a[0] = n; }
    return b;
}
fn plus(a: Field, b: Field) -> Field { var r = ZERO; for i in 17 { r.a[i] = a.a[i] + b.a[i]; } return reduce_field(r); }
fn sub(a: Field, b: Field) -> Field { var r = ZERO; for i in 17 { r.a[i] = a.a[i] + 65534 - b.a[i]; } r.a[0] -= 36; return reduce_field(r); }
fn mul(a: Field, b: Field) -> Field {
    var r = ZERO; for i in 17 { for j in 17 { let k = i + j;
        if k >= 17 { r.a[k - 17] += 19 * a.a[i] * b.a[j]; } else { r.a[k] += a.a[i] * b.a[j]; } } }
    return reduce_field(r);
}
fn equal(a: Field, b: Field) -> bool { for i in 17 { if a.a[i] != b.a[i] { return false; } } return true; }
fn power(x: Field, exponent: const u8[:]) -> Field {
    var r = ONE; for i in 255 { let k = 254 - i; r = mul(r, r);
        if ((exponent[k / 8] >> (k % 8)) & 1) != 0 { r = mul(r, x); } } return r;
}
fn identity() -> Point { return Point { ZERO, ONE, ONE, ZERO }; }
fn unpack(s: const u8[:]) -> Point, bool {
    if s.len != 32 { return identity(), false; }
    var y = ZERO; for j in 255 { y.a[j / 15] |= (((s[j / 8] as i64) >> (j % 8)) & 1) << (j % 15); }
    if !equal(y, reduce_field(y)) { return identity(), false; }
    let inv: u8[32] = [235, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127]; let root: u8[32] = [254, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 15];
    let yy = mul(y, y); let xx = mul(sub(yy, ONE), power(plus(mul(D, yy), ONE), inv));
    var x = power(xx, root); if !equal(mul(x, x), xx) { x = mul(x, SQRT_M1); }
    let sign = s[31] >> 7;
    if !equal(mul(x, x), xx) || (sign == 1 && equal(x, ZERO)) { return identity(), false; }
    if (x.a[0] & 1) != sign { x = sub(ZERO, x); }
    return Point { x, y, ONE, mul(x, y) }, true;
}
fn add_point(p: Point, q: Point) -> Point {
    let a = mul(sub(p.y, p.x), sub(q.y, q.x)); let b = mul(plus(p.y, p.x), plus(q.y, q.x));
    let c = mul(plus(D, D), mul(p.t, q.t)); let z = mul(p.z, q.z); let d = plus(z, z);
    let e = sub(b, a); let f = sub(d, c); let g = plus(d, c); let h = plus(b, a);
    return Point { mul(e, f), mul(g, h), mul(f, g), mul(e, h) };
}
fn scale(p: Point, s: const u8[:]) -> Point {
    var r = identity();
    for j in s.len * 8 { let i = s.len * 8 - 1 - j; r = add_point(r, r);
        if ((s[i / 8] >> (i % 8)) & 1) != 0 { r = add_point(r, p); } } return r;
}
fn same(p: Point, q: Point) -> bool {
    return equal(mul(p.x, q.z), mul(p.z, q.x)) && equal(mul(p.y, q.z), mul(p.z, q.y));
}
fn canonical(s: const u8[:]) -> bool {
    for j in 32 { let k = 31 - j; if s[k] != ORDER[k] { return s[k] < ORDER[k]; } } return false;
}
fn verify_signature(key: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    if sig.len != 64 || key.len != 32 || !canonical(sig[32..]) { return false; }
    let a, valid = unpack(key); if !valid || same(a, identity()) || !same(scale(a, ORDER), identity()) { return false; }
    let r, ok = unpack(sig[..32]); if !ok { return false; }
    let base, good = unpack(BASE); if !good { return false; }
    var input = str(sig[..32]); input.append(key); input.append(msg);
    let h = sha512(input);
    return same(scale(base, sig[32..]), add_point(r, scale(a, h)));
}

// Restricted DER decoder. Each child must fit entirely inside its parent.
struct Span { pos: i64 = 0, first: i64 = 0, end: i64 = 0 }
fn tlv(s: const u8[:], parent: Span&, tag: u8, out: Span&) -> bool {
    let i = parent.pos; if i < 0 || parent.end > s.len || i + 2 > parent.end || s[i] != tag { return false; }
    var n = s[i + 1] as i64; var start = i + 2;
    if n >= 128 {
        let count = n - 128; if count == 0 || count > 3 || start + count > parent.end || s[start] == 0 { return false; }
        n = 0; for j in count { n = n * 256 + s[start + j]; } if n < 128 { return false; } start += count; }
    if start + n > parent.end { return false; }
    out = Span { start, start, start + n }; parent.pos = start + n; return true;
}
fn algorithm(s: const u8[:], parent: Span&) -> bool {
    var a = Span { .. }; let oid: u8[5] = [6, 3, 43, 101, 112];
    return tlv(s, parent, 48, a) && s[a.first..a.end] == oid[..];
}
fn utc(s: const u8[:], v: Span&) -> i64 {
    var t = Span { .. }; if !tlv(s, v, 23, t) || t.end - t.first != 13 || s[t.end - 1] != 'Z' { return -1; }
    let digits = s[t.first..t.end - 1]; var x = 0;
    for c in digits { if c < '0' || c > '9' { return -1; } x = x * 10 + c - 48; }
    return x + (if x < 500000000000 { 20000000000000 } else { 19000000000000 });
}
fn san(s: const u8[:], t: Span&, host: const u8[:]) -> bool {
    var ext = Span { .. }; var list = Span { .. }; var item = Span { .. }; var oid = Span { .. }; var value = Span { .. }; var names = Span { .. }; var dns = Span { .. };
    let san_id: u8[3] = [85, 29, 17];
    if !tlv(s, t, 163, ext) || !tlv(s, ext, 48, list) || !tlv(s, list, 48, item) || !tlv(s, item, 6, oid) || s[oid.first..oid.end] != san_id[..] { return false; }
    if !tlv(s, item, 4, value) || !tlv(s, value, 48, names) || !tlv(s, names, 130, dns) { return false; }
    if t.pos != t.end || ext.pos != ext.end || list.pos != list.end || item.pos != item.end || value.pos != value.end || names.pos != names.end { return false; }
    return s[dns.first..dns.end] == host;
}
fn validate_chain(s: const u8[:], root_key: const u8[:], host: const u8[:], now: i64, out: u8[:]) -> bool {
    if out.len != 32 || host.len == 0 || host.len > 253 { return false; }
    for c in host { if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 46) { return false; } }
    var doc = Span { 0, 0, s.len }; var outer = Span { .. }; var t = Span { .. }; var sig = Span { .. };
    if !tlv(s, doc, 48, outer) || doc.pos != doc.end { return false; }
    let start = outer.pos;
    if !tlv(s, outer, 48, t) || !algorithm(s, outer) || !tlv(s, outer, 3, sig) || outer.pos != outer.end || sig.end - sig.first != 65 || s[sig.first] != 0 { return false; }
    var version = Span { .. }; var serial = Span { .. }; var issuer = Span { .. }; var validity = Span { .. }; var subject = Span { .. }; var spki = Span { .. }; var key = Span { .. };
    let v3: u8[3] = [2, 1, 2];
    if !tlv(s, t, 160, version) || s[version.first..version.end] != v3[..] || !tlv(s, t, 2, serial) || serial.end == serial.first || !algorithm(s, t) { return false; }
    if !tlv(s, t, 48, issuer) || !tlv(s, t, 48, validity) || !tlv(s, t, 48, subject) || !tlv(s, t, 48, spki) { return false; }
    let before = utc(s, validity); let after = utc(s, validity);
    if before < 0 || validity.pos != validity.end || now < before || now > after { return false; }
    if !algorithm(s, spki) || !tlv(s, spki, 3, key) || key.end - key.first != 33 || s[key.first] != 0 || spki.pos != spki.end { return false; }
    if !san(s, t, host) || !verify_signature(root_key, s[start..t.end], s[sig.first + 1..sig.end]) { return false; }
    for i in 32 { out[i] = s[key.first + 1 + i]; } return true;
}

// Restricted P-256 path validation. The trust anchor always comes from the caller.
struct Certificate {
    body: Span = Span { .. }, issuer: Span = Span { .. }, subject: Span = Span { .. },
    pub:  Span = Span { .. }, signature: Span = Span { .. }, depth: i64 = 255,
}
fn valid_date(t: i64) -> bool {
    let year = t / 10000000000;
    let month = t / 100000000 % 100;
    let day = t / 1000000 % 100;
    let days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if year < 1950 || year > 9999 || month < 1 || month > 12 || day < 1 { return false; }
    var last = days[month - 1];
    if month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) { last += 1; }
    return day <= last && t / 10000 % 100 < 24 && t / 100 % 100 < 60 && t % 100 < 60;
}
fn cert_time(s: const u8[:], v: Span&) -> i64 {
    if v.pos >= v.end { return -1; }
    if s[v.pos] == 23 { return utc(s, v); }
    var text = Span { .. };
    if !tlv(s, v, 24, text) || text.end - text.first != 15 || s[text.end - 1] != 90 { return -1; }
    var n: i64 = 0;
    for c in s[text.first..text.end - 1] { if c < 48 || c > 57 { return -1; } n = n * 10 + c - 48; }
    return if n >= 20500101000000 { n } else { -1 };
}
fn dns_name(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > 253 { return false; }
    var count = 0;
    var numeric = true;
    var dash = false;
    for ch in host {
        if ch == 46 {
            if count == 0 || dash { return false; }
            count = 0;
            continue;
        }
        if ch == 45 && count == 0 { return false; }
        dash = ch == 45;
        if ch < 48 || ch > 57 {
            if !dash && (ch < 97 || ch > 122) { return false; }
            numeric = false;
        }
        count += 1;
        if count > 63 { return false; }
    }
    return !numeric && count > 0 && !dash;
}
fn match_san(s: const u8[:], names: Span&, host: const u8[:]) -> bool {
    var matched = false;
    var item = Span { .. };
    while names.pos < names.end {
        let tag = s[names.pos];
        if !tlv(s, names, tag, item) { return false; }
        let name = s[item.first..item.end];
        if tag == 130 {
            if name == host && dns_name(host) { matched = true; }
        } else if tag == 135 {
            if name.len != 4 && name.len != 16 { return false; }
            if name.len == 4 && host == str(name[0] as i64, ".", name[1] as i64, ".", name[2] as i64, ".", name[3] as i64) { matched = true; }
        } else { return false; }
    }
    return matched;
}
fn constraints(s: const u8[:], t: Span&, ca: bool, host: const u8[:], cert: Certificate&) -> bool {
    var ext = Span { .. };
    var list = Span { .. };
    if !tlv(s, t, 163, ext) || t.pos != t.end || !tlv(s, ext, 48, list) || ext.pos != ext.end { return false; }
    var usage = false;
    var basic = false;
    var server = false;
    var matched = false;
    var seen: i64 = 0;
    while list.pos < list.end {
        var item = Span { .. };
        var oid = Span { .. };
        var value = Span { .. };
        var inner = Span { .. };
        if !tlv(s, list, 48, item) || !tlv(s, item, 6, oid) || oid.end - oid.first != 3 || s[oid.first] != 85 || s[oid.first + 1] != 29 { return false; }
        let id = s[oid.first + 2];
        if id >= 63 { return false; }
        let mask: i64 = 1 << id;
        if (seen & mask) != 0 { return false; }
        seen |= mask;
        let critical = item.pos < item.end && s[item.pos] == 1;
        if critical && (!tlv(s, item, 1, inner) || inner.end - inner.first != 1 || s[inner.first] != 255) { return false; }
        if !tlv(s, item, 4, value) || item.pos != item.end { return false; }
        if id == 14 || id == 35 {
            // Identifiers are hints. Chain links require matching DNs and signatures.
            if critical { return false; }
            continue;
        }
        if id == 15 {
            if !tlv(s, value, 3, inner) || value.pos != value.end || inner.end - inner.first != 2 { return false; }
            let bits = s[inner.first + 1];
            let unused = s[inner.first];
            if unused > 7 || (bits & ((1 << unused) - 1)) != 0 { return false; }
            usage = if ca { (bits & 4) != 0 } else { (bits & 132) == 128 };
            continue;
        }
        if !tlv(s, value, 48, inner) || value.pos != value.end { return false; }
        if id == 19 {
            if ca {
                var flag = Span { .. };
                if !critical || !tlv(s, inner, 1, flag) || flag.end - flag.first != 1 || s[flag.first] != 255 { return false; }
                if inner.pos < inner.end {
                    if !tlv(s, inner, 2, flag) || flag.end - flag.first != 1 || s[flag.first] >= 128 { return false; }
                    cert.depth = s[flag.first];
                }
                basic = true;
            }
            if inner.pos != inner.end { return false; }
        } else if id == 17 && !ca {
            matched = match_san(s, inner, host);
        } else if id == 37 && !ca {
            while inner.pos < inner.end {
                var purpose = Span { .. };
                if !tlv(s, inner, 6, purpose) { return false; }
                if s[purpose.first..purpose.end] == "\x2b\x06\x01\x05\x05\x07\x03\x01" { server = true; }
            }
        } else { return false; }
    }
    if ca { return basic && usage; }
    return matched && usage && server;
}
fn p256_cert(s: const u8[:], now: i64, ca: bool, host: const u8[:], cert: Certificate&) -> bool {
    if s.len > 16384 || !valid_date(now) { return false; }
    var doc = Span { 0, 0, s.len };
    var seq = Span { .. };
    var t = Span { .. };
    var tmp = Span { .. };
    var v = Span { .. };
    var pk = Span { .. };
    let sig_alg = "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    let key_alg = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    if !tlv(s, doc, 48, seq) || doc.pos != doc.end { return false; }
    cert.body.first = seq.pos;
    if !tlv(s, seq, 48, t) || !tlv(s, seq, 48, tmp) || s[tmp.first..tmp.end] != sig_alg { return false; }
    cert.body.end = t.end;
    if !tlv(s, seq, 3, tmp) || tmp.end - tmp.first < 9 || s[tmp.first] != 0 || seq.pos != seq.end { return false; }
    cert.signature = tmp;
    cert.signature.first += 1;
    if !tlv(s, t, 160, tmp) || s[tmp.first..tmp.end] != "\x02\x01\x02" || !tlv(s, t, 2, tmp) { return false; }
    let serial = s[tmp.first..tmp.end];
    if serial.len == 0 || serial.len > 20 || serial[0] >= 128 || (serial[0] == 0 && (serial.len == 1 || serial[1] < 128)) { return false; }
    if !tlv(s, t, 48, tmp) || s[tmp.first..tmp.end] != sig_alg || !tlv(s, t, 48, cert.issuer) || cert.issuer.first == cert.issuer.end || !tlv(s, t, 48, v) { return false; }
    let before = cert_time(s, v);
    let after = cert_time(s, v);
    if !valid_date(before) || !valid_date(after) || v.pos != v.end || now < before || now > after { return false; }
    if !tlv(s, t, 48, cert.subject) || (ca && cert.subject.first == cert.subject.end) || !tlv(s, t, 48, pk) || !tlv(s, pk, 48, tmp) || s[tmp.first..tmp.end] != key_alg { return false; }
    if !tlv(s, pk, 3, tmp) || pk.pos != pk.end || tmp.end - tmp.first != 66 || s[tmp.first] != 0 { return false; }
    cert.pub = tmp;
    cert.pub.first += 1;
    return constraints(s, t, ca, host, cert);
}
fn p256_verify(point: const u8[:], data: const u8[:], signature: const u8[:]) -> bool {
    var key = crypto_ecdsa::PublicKey { .. };
    return crypto_ecdsa::init(key, point) == 0 && crypto_ecdsa::verify_ecdsa(key, "ECDSA-P256-SHA256-DER", data, signature) == 0;
}
fn link_cert(s: const u8[:], child: Certificate&, parent: const u8[:], issuer: Certificate&) -> bool {
    if s[child.issuer.first..child.issuer.end] != parent[issuer.subject.first..issuer.subject.end] { return false; }
    return p256_verify(parent[issuer.pub.first..issuer.pub.end], s[child.body.first..child.body.end], s[child.signature.first..child.signature.end]);
}
fn validate_p256(leaf: const u8[:], intermediate: const u8[:], anchor: const u8[:], host: const u8[:], now: i64, out: u8[:]) -> bool {
    if out.len != 65 || host.len == 0 || host.len > 253 { return false; }
    var root = Certificate { .. };
    var end = Certificate { .. };
    if !p256_cert(anchor, now, true, "", root) || !p256_cert(leaf, now, false, host, end) { return false; }
    if intermediate.len == 0 {
        if !link_cert(leaf, end, anchor, root) { return false; }
    } else {
        var mid = Certificate { .. };
        if root.depth < 1 || !p256_cert(intermediate, now, true, "", mid) || !link_cert(intermediate, mid, anchor, root) || !link_cert(leaf, end, intermediate, mid) { return false; }
    }
    let point = leaf[end.pub.first..end.pub.end];
    var key = crypto_ecdsa::PublicKey { .. };
    if crypto_ecdsa::init(key, point) != 0 { return false; }
    for i in 65 { out[i] = point[i]; }
    return true;
}
