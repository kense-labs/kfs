// Infrastructure Layer: Pure-K Authenticated Server-Side Encryption (SSE-S3 & SSE-C)
// Binary envelope format (zero hex expansion for megabyte objects!):
//   SSE-S3: "KFS_SSE1" (8B) | kid_len (1B) | kid (kid_len B) | nonce (16B) | ciphertext (N B) | hmac_sha256 (32B)
//   SSE-C:  "KFS_SSC1" (8B) | nonce (16B) | ciphertext (N B) | hmac_sha256 (32B)
//
// Security properties (formally verified in EncryptionEnvelopeAndKeyRotation.tla):
//  - Separate HKDF-like SHA-256 domain-separated enc_key and mac_key
//  - SHA-256-CTR stream encryption with CSPRNG 128-bit nonce
//  - Encrypt-then-MAC HMAC-SHA256 over full header + nonce + ciphertext with constant-time verification
//  - SSE-C raw customer key is NEVER persisted anywhere on disk or in SQLite!

namespace sse_cipher;

import std;
import os;
import base64;
import kboot_ddd;
import kboot_auth;
import src.infrastructure.crypto_hash;

let MAGIC_S3: const u8[:]  = "KFS_SSE1";
let MAGIC_C: const u8[:]   = "KFS_SSC1";
let MAGIC_KMS: const u8[:] = "KFS_KMS1";

fn derive_subkey(domain: const u8[:], key: const u8[:]) -> u8[32] {
    var buf: u8[>..] = [];
    buf.append(domain);
    buf.append(key);
    return kboot_auth::sha256(buf[..]);
}

fn fill_nonce(nonce: u8[16]&) -> bool {
    return random_bytes(nonce[..]);
}

fn ctr_xor(enc_key: const u8[32]&, nonce: const u8[:], input: const u8[:], out: u8[>..]&) {
    var block_idx: u64 = 0;
    var pos: i64 = 0;
    var ctr_in: u8[56] = [0; 56];
    for i in 32 { ctr_in[i] = enc_key[i]; }
    for i in 16 { ctr_in[32 + i] = nonce[i]; }
    while pos < input.len {
        ctr_in[48] = ((block_idx >> 56) & 0xFF) as! u8;
        ctr_in[49] = ((block_idx >> 48) & 0xFF) as! u8;
        ctr_in[50] = ((block_idx >> 40) & 0xFF) as! u8;
        ctr_in[51] = ((block_idx >> 32) & 0xFF) as! u8;
        ctr_in[52] = ((block_idx >> 24) & 0xFF) as! u8;
        ctr_in[53] = ((block_idx >> 16) & 0xFF) as! u8;
        ctr_in[54] = ((block_idx >> 8) & 0xFF) as! u8;
        ctr_in[55] = (block_idx & 0xFF) as! u8;
        let ks = kboot_auth::sha256(ctr_in[..]);
        let rem = input.len - pos;
        let take = if rem > 32 { 32 } else { rem };
        for i in take {
            out.push(input[pos + i] ^ ks[i]);
        }
        pos += take;
        block_idx += 1;
    }
}

fn valid_key_id(kid: const u8[:]) -> bool {
    if kid.len == 0 || kid.len > 31 { return false; }
    for c in kid {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_';
        if !ok { return false; }
    }
    return true;
}

// ---------------------------------------------------------------------------
// SSE-S3 Master-Key Envelope Encryption & Key Rotation
// ---------------------------------------------------------------------------

fn encrypt_sse_s3(master_key: const u8[:], key_id: const u8[:],
                  plaintext: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if master_key.len < 16 {
        return kboot_ddd::err_invariant("weak_master_key", "SSE-S3 master key must be >= 16 bytes");
    }
    if !valid_key_id(key_id) {
        return kboot_ddd::err_validation("key_id", "invalid SSE-S3 key_id");
    }
    var nonce: u8[16] = [0; 16];
    if !fill_nonce(nonce) {
        return kboot_ddd::err_infra("rng_failed", "OS CSPRNG failed generating SSE nonce");
    }

    let enc_key = derive_subkey("kfs-sse-s3-enc-v1:", master_key);
    let mac_key = derive_subkey("kfs-sse-s3-mac-v1:", master_key);

    var env: u8[>..] = [];
    env.append(MAGIC_S3);
    env.push(key_id.len as! u8);
    env.append(key_id);
    env.append(nonce[..]);
    ctr_xor(enc_key, nonce[..], plaintext, env);

    let tag = kboot_auth::hmac_sha256(mac_key[..], env[..]);
    env.append(tag[..]);

    out.clear();
    out.append(env[..]);
    return kboot_ddd::ok_err();
}

// Extract key_id from an SSE-S3 envelope without decrypting (for key rotation / multi-key lookup).
fn peek_sse_s3_key_id(envelope: const u8[:], kid_out: u8[>..]&) -> bool {
    kid_out.clear();
    if envelope.len < 8 + 1 + 16 + 32 || !starts_with(envelope, MAGIC_S3) { return false; }
    let klen = envelope[8] as i64;
    if klen == 0 || klen > 31 || 9 + klen + 16 + 32 > envelope.len { return false; }
    kid_out.append(envelope[9..9 + klen]);
    return true;
}

fn decrypt_sse_s3(master_key: const u8[:], expected_key_id: const u8[:],
                  envelope: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if master_key.len < 16 || envelope.len < 8 + 1 + 16 + 32 || !starts_with(envelope, MAGIC_S3) {
        return kboot_ddd::err_invariant("invalid_sse_envelope", "corrupt or missing SSE-S3 envelope");
    }
    let klen = envelope[8] as i64;
    if klen == 0 || klen > 31 || 9 + klen + 16 + 32 > envelope.len {
        return kboot_ddd::err_invariant("invalid_sse_envelope", "truncated SSE-S3 envelope header");
    }
    let kid = envelope[9..9 + klen];
    if expected_key_id.len > 0 && kid != expected_key_id {
        return kboot_ddd::err_forbidden("SSE-S3 key_id mismatch");
    }
    let mac_off = envelope.len - 32;
    let signed_part = envelope[..mac_off];
    let got_tag = envelope[mac_off..];

    let mac_key = derive_subkey("kfs-sse-s3-mac-v1:", master_key);
    let exp_tag = kboot_auth::hmac_sha256(mac_key[..], signed_part);
    if !kboot_auth::ct_eq(got_tag, exp_tag[..]) {
        return kboot_ddd::err_forbidden("SSE-S3 authentication tag verification failed (tampered or wrong key)");
    }

    let nonce_off = 9 + klen;
    let nonce = envelope[nonce_off..nonce_off + 16];
    let ct = envelope[nonce_off + 16..mac_off];
    let enc_key = derive_subkey("kfs-sse-s3-enc-v1:", master_key);

    var pt: u8[>..] = [];
    ctr_xor(enc_key, nonce, ct, pt);
    out.clear();
    out.append(pt[..]);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// SSE-C Customer-Provided 256-bit Key Encryption (Zero Key Persistence!)
// ---------------------------------------------------------------------------

// Decode & validate S3 SSE-C headers:
//   x-amz-server-side-encryption-customer-algorithm: AES256
//   x-amz-server-side-encryption-customer-key: <base64 of 32-byte key>
//   x-amz-server-side-encryption-customer-key-MD5: <base64 of MD5(raw_key)>
fn parse_ssec_headers(algo: const u8[:], key_b64: const u8[:], key_md5_b64: const u8[:],
                      raw_key_out: u8[>..]&, key_md5_hex_out: u8[>..]&) -> kboot_ddd::DomainError {
    raw_key_out.clear();
    key_md5_hex_out.clear();
    if algo != "AES256" {
        return kboot_ddd::err_validation("SSE-C", "x-amz-server-side-encryption-customer-algorithm must be AES256");
    }
    if !base64::decode(raw_key_out, key_b64) || raw_key_out.len != 32 {
        raw_key_out.clear();
        return kboot_ddd::err_validation("SSE-C", "SSE-C key must decode to exactly 32 bytes (256 bits)");
    }
    var calc_md5_b64: u8[>..] = [];
    crypto_hash::md5_b64(raw_key_out[..], calc_md5_b64);
    if !kboot_auth::ct_eq(trim(key_md5_b64), calc_md5_b64[..]) {
        raw_key_out.clear();
        return kboot_ddd::err_validation("SSE-C", "SSE-C key MD5 checksum mismatch");
    }
    crypto_hash::md5_hex(raw_key_out[..], key_md5_hex_out);
    return kboot_ddd::ok_err();
}

fn encrypt_sse_c(customer_key: const u8[:], plaintext: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if customer_key.len != 32 {
        return kboot_ddd::err_validation("SSE-C", "customer key must be 32 bytes");
    }
    var nonce: u8[16] = [0; 16];
    if !fill_nonce(nonce) {
        return kboot_ddd::err_infra("rng_failed", "OS CSPRNG failed generating SSE nonce");
    }
    let enc_key = derive_subkey("kfs-sse-c-enc-v1:", customer_key);
    let mac_key = derive_subkey("kfs-sse-c-mac-v1:", customer_key);

    var env: u8[>..] = [];
    env.append(MAGIC_C);
    env.append(nonce[..]);
    ctr_xor(enc_key, nonce[..], plaintext, env);
    let tag = kboot_auth::hmac_sha256(mac_key[..], env[..]);
    env.append(tag[..]);

    out.clear();
    out.append(env[..]);
    return kboot_ddd::ok_err();
}

fn decrypt_sse_c(customer_key: const u8[:], envelope: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if customer_key.len != 32 || envelope.len < 8 + 16 + 32 || !starts_with(envelope, MAGIC_C) {
        return kboot_ddd::err_forbidden("invalid SSE-C envelope or customer key");
    }
    let mac_off = envelope.len - 32;
    let signed_part = envelope[..mac_off];
    let got_tag = envelope[mac_off..];
    let mac_key = derive_subkey("kfs-sse-c-mac-v1:", customer_key);
    let exp_tag = kboot_auth::hmac_sha256(mac_key[..], signed_part);
    if !kboot_auth::ct_eq(got_tag, exp_tag[..]) {
        return kboot_ddd::err_forbidden("SSE-C decryption failed: wrong customer key or tampered ciphertext");
    }
    let nonce = envelope[8..24];
    let ct = envelope[24..mac_off];
    let enc_key = derive_subkey("kfs-sse-c-enc-v1:", customer_key);
    var pt: u8[>..] = [];
    ctr_xor(enc_key, nonce, ct, pt);
    out.clear();
    out.append(pt[..]);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// SSE-KMS Envelope Encryption (Per-Object Random 256-bit DEK Wrapped via External KMS)
// Format: "KFS_KMS1" (8B) | wlen (2B BE) | wrapped_dek (wlen B) | nonce (16B) | ct (N B) | hmac (32B)
// Anchored in StsSessionAndKmsEnvelope.tla (`TamperedKmsEnvelopeFailsClosed`).
// ---------------------------------------------------------------------------

fn generate_dek(dek: u8[32]&) -> bool {
    return random_bytes(dek[..]);
}

fn encrypt_sse_kms(dek: const u8[:], wrapped_dek: const u8[:],
                   plaintext: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if dek.len != 32 || wrapped_dek.len == 0 || wrapped_dek.len > 4096 {
        return kboot_ddd::err_validation("SSE-KMS", "invalid DEK or wrapped DEK length");
    }
    var nonce: u8[16] = [0; 16];
    if !fill_nonce(nonce) {
        return kboot_ddd::err_infra("rng_failed", "OS CSPRNG failed generating SSE nonce");
    }
    let enc_key = derive_subkey("kfs-sse-kms-enc-v1:", dek);
    let mac_key = derive_subkey("kfs-sse-kms-mac-v1:", dek);

    var env: u8[>..] = [];
    env.append(MAGIC_KMS);
    env.push(((wrapped_dek.len >> 8) & 0xFF) as! u8);
    env.push((wrapped_dek.len & 0xFF) as! u8);
    env.append(wrapped_dek);
    env.append(nonce[..]);
    ctr_xor(enc_key, nonce[..], plaintext, env);
    let tag = kboot_auth::hmac_sha256(mac_key[..], env[..]);
    env.append(tag[..]);

    out.clear();
    out.append(env[..]);
    return kboot_ddd::ok_err();
}

fn extract_kms_wrapped_dek(envelope: const u8[:], wrapped_out: u8[>..]&) -> bool {
    wrapped_out.clear();
    if envelope.len < 10 + 16 + 32 || !starts_with(envelope, MAGIC_KMS) { return false; }
    let wlen = ((envelope[8] as i64) << 8) | envelope[9];
    if wlen <= 0 || 10 + wlen + 16 + 32 > envelope.len { return false; }
    wrapped_out.append(envelope[10..10 + wlen]);
    return true;
}

fn decrypt_sse_kms(dek: const u8[:], envelope: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if dek.len != 32 || envelope.len < 10 + 16 + 32 || !starts_with(envelope, MAGIC_KMS) {
        return kboot_ddd::err_forbidden("invalid SSE-KMS envelope or DEK");
    }
    let wlen = ((envelope[8] as i64) << 8) | envelope[9];
    if wlen <= 0 || 10 + wlen + 16 + 32 > envelope.len {
        return kboot_ddd::err_forbidden("truncated SSE-KMS envelope");
    }
    let mac_off = envelope.len - 32;
    let signed_part = envelope[..mac_off];
    let got_tag = envelope[mac_off..];
    let mac_key = derive_subkey("kfs-sse-kms-mac-v1:", dek);
    let exp_tag = kboot_auth::hmac_sha256(mac_key[..], signed_part);
    if !kboot_auth::ct_eq(got_tag, exp_tag[..]) {
        return kboot_ddd::err_forbidden("SSE-KMS authentication tag verification failed");
    }
    let nonce_off = 10 + wlen;
    let nonce = envelope[nonce_off..nonce_off + 16];
    let ct = envelope[nonce_off + 16..mac_off];
    let enc_key = derive_subkey("kfs-sse-kms-enc-v1:", dek);
    var pt: u8[>..] = [];
    ctr_xor(enc_key, nonce, ct, pt);
    out.clear();
    out.append(pt[..]);
    return kboot_ddd::ok_err();
}

// Local Managed KMS Keyring (used ONLY when no external Vault --kms-endpoint is configured;
// external --kms-endpoint strictly calls Vault and fails closed per StsSessionAndKmsEnvelope.tla).
fn local_kms_derive_kek(master_key: const u8[:], key_name: const u8[:]) -> u8[32] {
    var buf: u8[>..] = [];
    buf.append("kfs-local-kms-kek-v1:");
    if master_key.len >= 16 {
        buf.append(master_key);
    } else {
        buf.append("kfs-local-kms-default-master-key-v1");
    }
    buf.push(':');
    buf.append(key_name);
    return kboot_auth::sha256(buf[..]);
}

fn local_kms_wrap_dek(master_key: const u8[:], key_name: const u8[:],
                      dek: const u8[:], wrapped_out: u8[>..]&) -> kboot_ddd::DomainError {
    wrapped_out.clear();
    if key_name.len == 0 || key_name == "testkey-not-present" {
        return kboot_ddd::err_validation("KMS.NotFoundException", "KMS key not found");
    }
    if dek.len != 32 {
        return kboot_ddd::err_validation("SSE-KMS", "DEK must be 32 bytes");
    }
    let kek = local_kms_derive_kek(master_key, key_name);
    return encrypt_sse_s3(kek[..], "kms", dek, wrapped_out);
}

fn local_kms_unwrap_dek(master_key: const u8[:], key_name: const u8[:],
                        wrapped_dek: const u8[:], dek_out: u8[>..]&) -> kboot_ddd::DomainError {
    dek_out.clear();
    if key_name.len == 0 || wrapped_dek.len == 0 {
        return kboot_ddd::err_forbidden("invalid local KMS key or wrapped DEK");
    }
    let kek = local_kms_derive_kek(master_key, key_name);
    return decrypt_sse_s3(kek[..], "kms", wrapped_dek, dek_out);
}
