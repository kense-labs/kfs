namespace crypto_ecdsa;
import std;
import os;
import .modular;
import .digest_sha2;
struct Point { x: modular::Num = modular::Num { .. }, y: modular::Num = modular::Num { .. }, z: modular::Num = modular::Num { .. } }
struct PublicKey { point: Point = Point { .. }, active: bool = false }
fn ecdsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid P-256 public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
fn prime() -> modular::Field { return modular::field("\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"); }
fn order() -> modular::Field { return modular::field("\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"); }
fn base(f: const modular::Field&) -> Point {
    return Point { x: modular::enter(f, modular::load("\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96")), y: modular::enter(f, modular::load("\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5")), z: f.one };
}
fn twice(f: const modular::Field&, a: modular::Num) -> modular::Num { return modular::add(f, a, a); }
fn square(f: const modular::Field&, a: modular::Num) -> modular::Num { return modular::mul(f, a, a); }
fn inverse(f: const modular::Field&, a: modular::Num) -> modular::Num {
    let exp = modular::sub_raw(f.modulus, modular::small(2), 8); return modular::power(f, a, exp, 256);
}
// Jacobian point doubling for a = -3.
fn double_point(f: const modular::Field&, p: Point) -> Point {
    if modular::zero(p.z, 8) || modular::zero(p.y, 8) { return Point { .. }; }
    let delta = square(f, p.z); let gamma = square(f, p.y); let beta = modular::mul(f, p.x, gamma);
    let factor = modular::mul(f, modular::sub(f, p.x, delta), modular::add(f, p.x, delta));
    let alpha = modular::add(f, twice(f, factor), factor);
    let four = twice(f, twice(f, beta)); let x = modular::sub(f, square(f, alpha), twice(f, four));
    let z = twice(f, modular::mul(f, p.y, p.z));
    let y = modular::sub(f, modular::mul(f, alpha, modular::sub(f, four, x)), twice(f, twice(f, twice(f, square(f, gamma)))));
    return Point { x: x, y: y, z: z };
}
// The second operand has affine coordinates (z = 1).
fn plus(f: const modular::Field&, p: Point, q: Point) -> Point {
    if modular::zero(p.z, 8) { return q; }
    let zz = square(f, p.z);
    let h = modular::sub(f, modular::mul(f, q.x, zz), p.x);
    let r = modular::sub(f, modular::mul(f, q.y, modular::mul(f, p.z, zz)), p.y);
    if modular::zero(h, 8) { if modular::zero(r, 8) { return double_point(f, p); } return Point { .. }; }
    let hh = square(f, h); let hhh = modular::mul(f, h, hh); let v = modular::mul(f, p.x, hh);
    let x = modular::sub(f, modular::sub(f, square(f, r), hhh), twice(f, v));
    let y = modular::sub(f, modular::mul(f, r, modular::sub(f, v, x)), modular::mul(f, p.y, hhh));
    return Point { x: x, y: y, z: modular::mul(f, p.z, h) };
}
fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, encoded: const u8[:]) -> i64 {
    if encoded.len != 65 || encoded[0] != 4 { return 1; }
    let f = prime(); let x = modular::load(encoded[1..33]); let y = modular::load(encoded[33..]);
    if modular::cmp(x, f.modulus, 8) >= 0 || modular::cmp(y, f.modulus, 8) >= 0 { return 1; }
    let a = modular::enter(f, x); let b = modular::enter(f, y); let coef = modular::enter(f, modular::load("\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc\x65\x1d\x06\xb0\xcc\x53\xb0\xf6\x3b\xce\x3c\x3e\x27\xd2\x60\x4b"));
    let cube = modular::mul(f, square(f, a), a); let rhs = modular::add(f, modular::sub(f, cube, modular::add(f, twice(f, a), a)), coef);
    if modular::cmp(square(f, b), rhs, 8) != 0 { return 1; }
    key = PublicKey { point: Point { x: a, y: b, z: f.one }, active: true }; return 0;
}
fn integer(s: const u8[:], p: i64&, value: modular::Num&) -> bool {
    if s.len - p < 3 || s[p] != 2 { return false; } let size = s[p + 1] as i64; p += 2;
    if size < 1 || size > 33 || size > s.len - p || s[p] >= 128 { return false; }
    let end = p + size; if s[p] == 0 && size > 1 { if s[p + 1] < 128 { return false; } p += 1; }
    if end - p > 32 { return false; } value = modular::load(s[p..end]); p = end; return true;
}
fn verify_ecdsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if !key.active { return 1; }
    var r = modular::Num { .. }; var s = modular::Num { .. };
    if algorithm == "ES256" {
        if signature.len != 64 { return 3; } r = modular::load(signature[0..32]); s = modular::load(signature[32..]);
    } else if algorithm == "ECDSA-P256-SHA256-DER" {
        if signature.len < 8 || signature.len > 72 || signature[0] != 48 || signature[1] != signature.len - 2 { return 3; }
        var p = 2; if !integer(signature, p, r) || !integer(signature, p, s) || p != signature.len { return 3; }
    } else { return 2; }
    let n = order(); if modular::zero(r, 8) || modular::zero(s, 8) || modular::cmp(r, n.modulus, 8) >= 0 || modular::cmp(s, n.modulus, 8) >= 0 { return 3; }
    let hash = digest_sha2::sha256(message); var z = modular::load(hash);
    if modular::cmp(z, n.modulus, 8) >= 0 { z = modular::sub_raw(z, n.modulus, 8); }
    let w = inverse(n, modular::enter(n, s)); let a = modular::mul(n, w, z); let b = modular::mul(n, w, r);
    let f = prime(); let g = base(f); var sum = Point { .. };
    for i in 256 {
        sum = double_point(f, sum); if modular::bit(a, 255 - i) { sum = plus(f, sum, g); } if modular::bit(b, 255 - i) { sum = plus(f, sum, key.point); }
    }
    if modular::zero(sum.z, 8) { return 4; }
    var x = modular::leave(f, modular::mul(f, sum.x, inverse(f, square(f, sum.z))));
    if modular::cmp(x, n.modulus, 8) >= 0 { x = modular::sub_raw(x, n.modulus, 8); }
    return if modular::cmp(x, r, 8) == 0 { 0 } else { 4 };
}

// RFC 6979 section 3.2 with qlen = hlen = 256.
fn mac256(key: const u8[:], data: const u8[:]) -> u8[32] {
    assert(key.len == 32);
    var inner: u8[64] = [54; 64];
    var outer: u8[64] = [92; 64];
    for i in 32 { inner[i] ^= key[i]; outer[i] ^= key[i]; }
    var h = digest_sha2::sha256_init();
    digest_sha2::sha256_update(h, inner);
    digest_sha2::sha256_update(h, data);
    let mid = digest_sha2::sha256_final(h);
    var g = digest_sha2::sha256_init();
    digest_sha2::sha256_update(g, outer);
    digest_sha2::sha256_update(g, mid);
    return digest_sha2::sha256_final(g);
}
fn reduce_order(n: const modular::Field&, x: modular::Num) -> modular::Num {
    if modular::cmp(x, n.modulus, 8) >= 0 { return modular::sub_raw(x, n.modulus, 8); }
    return x;
}
fn select_num(a: modular::Num, b: modular::Num, mask: u64) -> modular::Num {
    var out = a;
    for i in 8 { out.w[i] ^= (a.w[i] ^ b.w[i]) & mask; }
    return out;
}
fn times_base(f: const modular::Field&, scalar: modular::Num) -> Point {
    let generator = base(f);
    var p = Point { .. };
    for j in 256 {
        let bit = 255 - j;
        let mask = ((scalar.w[bit / 32] >> (bit % 32)) & 1) * modular::MASK;
        let doubled = double_point(f, p);
        let added = plus(f, doubled, generator);
        p = Point { select_num(doubled.x, added.x, mask), select_num(doubled.y, added.y, mask), select_num(doubled.z, added.z, mask) };
    }
    return p;
}
fn der_int(bytes: const u8[:], out: u8[>..]&) {
    var first = 0;
    while first + 1 < bytes.len && bytes[first] == 0 { first += 1; }
    let padded = bytes[first] >= 128;
    out.push(2);
    out.push((bytes.len - first + (if padded { 1 } else { 0 })) as u8);
    if padded { out.push(0); }
    out.append(bytes[first..]);
}
fn sign_p256(secret: const u8[:], point: const u8[:], message: const u8[:], out: u8[>..]&) -> bool {
    if secret.len != 32 || point.len != 65 { return false; }
    let n = order();
    let d = modular::load(secret);
    if modular::zero(d, 8) || modular::cmp(d, n.modulus, 8) >= 0 { return false; }
    var key = PublicKey { .. };
    if init(key, point) != 0 { return false; }
    let f = prime();
    let pub = times_base(f, d);
    let zz = square(f, pub.z);
    let px = modular::mul(f, key.point.x, zz);
    let py = modular::mul(f, key.point.y, modular::mul(f, zz, pub.z));
    if modular::cmp(pub.x, px, 8) != 0 || modular::cmp(pub.y, py, 8) != 0 { return false; }
    let digest = digest_sha2::sha256(message);
    let z = reduce_order(n, modular::load(digest));
    var input: u8[97] = [0; 97];
    modular::store(z, input[65..]);
    var v: u8[32] = [1; 32];
    var k: u8[32] = [0; 32];
    for i in 32 { input[33 + i] = secret[i]; }
    for step in 2 {
        for i in 32 { input[i] = v[i]; }
        input[32] = step as u8;
        k = mac256(k, input);
        v = mac256(k, v);
    }
    for attempt in 16 {
        v = mac256(k, v);
        let nonce = modular::load(v);
        if !modular::zero(nonce, 8) && modular::cmp(nonce, n.modulus, 8) < 0 {
            let p = times_base(f, nonce);
            let x = modular::leave(f, modular::mul(f, p.x, inverse(f, square(f, p.z))));
            let r = reduce_order(n, x);
            let rd = modular::mul(n, modular::enter(n, r), d);
            let s = modular::mul(n, inverse(n, modular::enter(n, nonce)), modular::add(n, z, rd));
            if !modular::zero(r, 8) && !modular::zero(s, 8) {
                var bytes: u8[32] = [0; 32];
                var body = str("");
                modular::store(r, bytes);
                der_int(bytes, body);
                modular::store(s, bytes);
                der_int(bytes, body);
                var sig = str("");
                sig.push(48); sig.push(body.len as u8); sig.append(body);
                if verify_ecdsa(key, "ECDSA-P256-SHA256-DER", message, sig) != 0 { return false; }
                out.append(sig);
                return true;
            }
        }
        for i in 32 { input[i] = v[i]; }
        input[32] = 0;
        k = mac256(k, input[..33]);
        v = mac256(k, v);
    }
    return false;
}

// RFC 5915, namedCurve secp256r1 with uncompressed publicKey.
fn encode_sec1(scalar: const u8[:], out: u8[:]) -> bool {
    if scalar.len != 32 || out.len != 121 { return false; }
    let d = modular::load(scalar);
    let n = order();
    if modular::zero(d, 8) || modular::cmp(d, n.modulus, 8) >= 0 { return false; }
    let f = prime();
    let p = times_base(f, d);
    if modular::zero(p.z, 8) { return false; }
    let inv = inverse(f, p.z);
    let zz = square(f, inv);
    let x = modular::leave(f, modular::mul(f, p.x, zz));
    let y = modular::leave(f, modular::mul(f, p.y, modular::mul(f, zz, inv)));
    var result: u8[121] = [0; 121];
    let prefix = "\x30\x77\x02\x01\x01\x04\x20";
    let curve = "\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04";
    for i in prefix.len { result[i] = prefix[i]; }
    for i in 32 { result[7 + i] = scalar[i]; }
    for i in curve.len { result[39 + i] = curve[i]; }
    modular::store(x, result[57..89]);
    modular::store(y, result[89..121]);
    for i in 121 { out[i] = result[i]; }
    return true;
}
fn generate_sec1(out: u8[:]) -> bool {
    if out.len != 121 { return false; }
    var candidate: u8[32] = [0; 32];
    for attempt in 16 {
        if !random_bytes(candidate[..]) { return false; }
        if encode_sec1(candidate, out) { return true; }
    }
    return false;
}
