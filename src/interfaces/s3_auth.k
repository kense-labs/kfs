// Interfaces Layer: S3 Authentication (AWS SigV4 Header + Presigned URL + Bearer Admin),
// IAM / Bucket Policy Authorization Gate, and Append-Only Security Audit JSONL.

namespace s3_auth;

import std;
import os;
import json;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import src.domain.bucket_ctx;
import src.domain.iam_ctx;
import src.infrastructure.crypto_hash;
import src.application.admin_service;
import src.application.enterprise_service;

struct AuthResult {
    ok: bool = false,
    principal: iam_ctx::AuthPrincipal = iam_ctx::AuthPrincipal { .. },
    err_code: u8[..63] = "",
    err_msg: u8[..255] = "",
}

// Authenticate an incoming HTTP request:
//  - If SigV4 Authorization header or Presigned URL query params are present:
//    MUST verify signature against root key or enabled IAM user (fail-closed on bad signature!).
//  - If Authorization: Bearer <root_secret_key> on admin routes: authenticates as root.
//  - If NO credentials supplied: returns anonymous principal (subsequently checked by bucket policy + PAB).
fn authenticate_request(db: const kboot_orm::Db&, req: const kboot_http::Request&,
                        root_ak: const u8[:], root_sk: const u8[:], now_sec: i64) -> AuthResult {
    let auth_hdr = trim(kboot_http::req_header(req, "Authorization"));
    var q_alg: u8[>..] = [];
    let has_presign = kboot_http::req_query(req, "X-Amz-Algorithm", q_alg);

    // 1. Admin Bearer token support for `/kfs/admin/*`
    if starts_with(auth_hdr, "Bearer ") {
        let tok = trim(auth_hdr[7..]);
        if root_sk.len > 0 && kboot_auth::ct_eq(tok, root_sk) {
            return AuthResult {
                ok: true,
                principal: iam_ctx::AuthPrincipal {
                    authenticated: true,
                    is_root: true,
                    access_key: kboot_ddd::clip(root_ak, 63),
                    role: "admin",
                    ..
                },
                ..
            };
        }
        return AuthResult {
            ok: false,
            err_code: "AccessDenied",
            err_msg: "Invalid admin bearer token",
            ..
        };
    }

    // 2. Anonymous request (no Authorization header and no presigned query)
    if auth_hdr.len == 0 && !has_presign {
        return AuthResult {
            ok: true,
            principal: iam_ctx::AuthPrincipal { authenticated: false, is_root: false, role: "anonymous", .. },
            ..
        };
    }

    // 3. AWS Signature Version 4 (Header or Presigned URL)
    let parsed = crypto_hash::parse_sigv4_request(req);
    if !parsed.valid {
        return AuthResult {
            ok: false,
            err_code: "AuthorizationHeaderMalformed",
            err_msg: "Malformed AWS4-HMAC-SHA256 authorization header or presigned URL",
            ..
        };
    }

    // Look up credential (root first, then SQLite IAM users)
    if parsed.access_key[..] == root_ak {
        if !crypto_hash::verify_sigv4(req, parsed, root_sk, now_sec) {
            return AuthResult {
                ok: false,
                err_code: "SignatureDoesNotMatch",
                err_msg: "The request signature we calculated does not match the signature you provided",
                ..
            };
        }
        return AuthResult {
            ok: true,
            principal: iam_ctx::AuthPrincipal {
                authenticated: true,
                is_root: true,
                access_key: parsed.access_key,
                role: "admin",
                ..
            },
            ..
        };
    }

    // Check temporary STS credentials if X-Amz-Security-Token is supplied
    var sec_tok: u8[>..] = [];
    let hdr_tok = trim(kboot_http::req_header(req, "x-amz-security-token"));
    if hdr_tok.len > 0 {
        sec_tok.append(hdr_tok);
    } else {
        let _ = kboot_http::req_query(req, "X-Amz-Security-Token", sec_tok);
    }
    if sec_tok.len > 0 {
        var sts_sk: u8[>..] = [];
        var sts_role: u8[>..] = [];
        var sts_pol: u8[>..] = [];
        if !enterprise_service::qry_verify_sts_session(db, parsed.access_key[..], sec_tok[..], now_sec, sts_sk, sts_role, sts_pol) {
            return AuthResult {
                ok: false,
                err_code: "ExpiredToken",
                err_msg: "The provided STS security token is expired, revoked, or invalid",
                ..
            };
        }
        if !crypto_hash::verify_sigv4(req, parsed, sts_sk[..], now_sec) {
            return AuthResult {
                ok: false,
                err_code: "SignatureDoesNotMatch",
                err_msg: "The request signature we calculated does not match the signature you provided",
                ..
            };
        }
        return AuthResult {
            ok: true,
            principal: iam_ctx::AuthPrincipal {
                authenticated: true,
                is_root: sts_role[..] == "admin",
                access_key: parsed.access_key,
                role: kboot_ddd::clip(sts_role[..], 31),
                policy_json: kboot_ddd::clip(sts_pol[..], 4095),
            },
            ..
        };
    }

    var user = iam_ctx::IamUserAggregate { .. };
    let found, qerr = admin_service::qry_get_iam_user(db, parsed.access_key[..], user);
    if kboot_ddd::is_err(qerr) || !found || !user.enabled {
        return AuthResult {
            ok: false,
            err_code: "InvalidAccessKeyId",
            err_msg: "The AWS Access Key Id you provided does not exist in our records",
            ..
        };
    }
    if !crypto_hash::verify_sigv4(req, parsed, user.secret_key[..], now_sec) {
        return AuthResult {
            ok: false,
            err_code: "SignatureDoesNotMatch",
            err_msg: "The request signature we calculated does not match the signature you provided",
            ..
        };
    }
    return AuthResult {
        ok: true,
        principal: iam_ctx::AuthPrincipal {
            authenticated: true,
            is_root: false,
            access_key: user.access_key,
            role: user.role,
            policy_json: user.policy_json,
        },
        ..
    };
}

// Append structured JSONL audit event if `audit_log_path` is configured.
fn write_audit_event(audit_log_path: const u8[:], req_id: const u8[:],
                     principal: const iam_ctx::AuthPrincipal&,
                     method: const u8[:], path: const u8[:], action: const u8[:], status: i32) {
    if audit_log_path.len == 0 { return; }
    var line: u8[>..] = [];
    line.append("{\"ts_ms\":"); format(line, kboot_ddd::now_ms());
    line.append(",\"req_id\":"); json::format_string(line, req_id);
    line.append(",\"actor\":"); json::format_string(line, if principal.authenticated { principal.access_key[..] } else { "anonymous" });
    line.append(",\"method\":"); json::format_string(line, method);
    line.append(",\"path\":"); json::format_string(line, path);
    line.append(",\"action\":"); json::format_string(line, action);
    line.append(",\"status\":"); format(line, status);
    line.append("}\n");
    let _ = append_file(audit_log_path, line[..]);
}
