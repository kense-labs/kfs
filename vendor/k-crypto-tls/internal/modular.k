namespace modular;
import std;
// Little-endian base-2^32 limbs. Variable-time arithmetic, for experimental use only.
struct Num { w: u64[8] = [0; 8] }
struct Field { n: i64, modulus: Num, inv: u64, one: Num }
let MASK: u64 = 0xffffffff;
fn load(s: const u8[:]) -> Num {
    var a = Num { .. }; for i in s.len { a.w[i / 4] |= (s[s.len - i - 1] as u64) << (8 * (i % 4)); } return a;
}
fn store(a: Num, dst: u8[:]) {
    for i in dst.len { dst[dst.len - i - 1] = (a.w[i / 4] >> (8 * (i % 4))) as! u8; }
}
fn small(v: u64) -> Num { var a = Num { .. }; a.w[0] = v; return a; }
fn cmp(a: Num, b: Num, n: i64) -> i64 {
    var j = n; while j > 0 { j -= 1; if a.w[j] != b.w[j] { return if a.w[j] < b.w[j] { -1 } else { 1 }; } } return 0;
}
fn zero(a: Num, n: i64) -> bool { for i in n { if a.w[i] != 0 { return false; } } return true; }
fn sub_raw(a: Num, b: Num, n: i64) -> Num {
    var z = Num { .. }; var borrow: u64 = 0;
    for i in n { let v = a.w[i] - b.w[i] - borrow; z.w[i] = v & MASK; borrow = v >> 63; }
    return z;
}
fn add_raw(a: Num, b: Num, n: i64, z: Num&) -> u64 {
    var carry: u64 = 0; for i in n { let v = a.w[i] + b.w[i] + carry; z.w[i] = v & MASK; carry = v >> 32; } return carry;
}
fn add(f: const Field&, a: Num, b: Num) -> Num {
    var z = Num { .. }; let carry = add_raw(a, b, f.n, z);
    if carry != 0 || cmp(z, f.modulus, f.n) >= 0 { return sub_raw(z, f.modulus, f.n); } return z;
}
fn sub(f: const Field&, a: Num, b: Num) -> Num {
    let diff = sub_raw(a, b, f.n); if cmp(a, b, f.n) >= 0 { return diff; }
    var z = Num { .. }; add_raw(diff, f.modulus, f.n, z); return z;
}
fn enter(f: const Field&, x: Num) -> Num {
    var a = x; for j in 0..(32 * f.n) { a = add(f, a, a); } return a;
}
fn field(modulus: const u8[:]) -> Field {
    let m = load(modulus); var inv: u64 = 1; for j in 5 { inv *= 2 - m.w[0] * inv; }
    var f = Field { n: modulus.len / 4, modulus: m, inv: (0 - inv) & MASK, one: Num { .. } };
    f.one = enter(f, small(1)); return f;
}
// Montgomery product, followed by one conditional subtraction.
fn mul(f: const Field&, a: Num, b: Num) -> Num {
    var t: u64[18] = [0; 18]; let n = f.n;
    for i in n {
        var carry: u64 = 0;
        for j in n { let v = t[i + j] + a.w[i] * b.w[j] + carry; t[i + j] = v & MASK; carry = v >> 32; }
        t[i + n] = carry;
    }
    for i in n {
        let q = (t[i] * f.inv) & MASK; var carry: u64 = 0;
        for j in n { let v = t[i + j] + q * f.modulus.w[j] + carry; t[i + j] = v & MASK; carry = v >> 32; }
        var k = i + n; while carry != 0 { let v = t[k] + carry; t[k] = v & MASK; carry = v >> 32; k += 1; }
    }
    var z = Num { .. }; for i in n { z.w[i] = t[n + i]; }
    if t[n + n] != 0 || cmp(z, f.modulus, n) >= 0 { return sub_raw(z, f.modulus, n); } return z;
}
fn leave(f: const Field&, a: Num) -> Num { return mul(f, a, small(1)); }
fn bit(a: Num, pos: i64) -> bool { return ((a.w[pos / 32] >> (pos % 32)) & 1) != 0; }
fn power(f: const Field&, base: Num, exponent: Num, bits: i64) -> Num {
    var v = f.one; var i = bits; while i > 0 { i -= 1; v = mul(f, v, v); if bit(exponent, i) { v = mul(f, v, base); } } return v;
}
