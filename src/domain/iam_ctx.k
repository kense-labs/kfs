// Bounded Context: IAM & Bucket Policy Authorization (Multi-Tenancy, S3 Actions,
// Wildcard ARN Matching, Explicit Deny Precedence, PublicAccessBlock)
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.

namespace iam_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.bucket_ctx;

@kboot_ddd::BoundedContext("iam", "1.0")
struct IamContext {}

@kboot_ddd::Aggregate("IamUser", "iam")
struct IamUserAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    access_key: u8[..63] = "",
    secret_key: u8[..127] = "",
    role: u8[..31] = "user", // admin | readwrite | readonly | user
    policy_json: u8[..4095] = "",
    enabled: bool = true,
}

@kboot_ddd::ValueObject("AuthPrincipal")
struct AuthPrincipal {
    authenticated: bool = false,
    is_root: bool = false,
    access_key: u8[..63] = "",
    role: u8[..31] = "anonymous",
    policy_json: u8[..4095] = "",
}

fn access_key_valid(ak: const u8[:]) -> bool {
    if ak.len < 3 || ak.len > 63 { return false; }
    for c in ak {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-';
        if !ok { return false; }
    }
    return true;
}

fn secret_key_valid(sk: const u8[:]) -> bool {
    return sk.len >= 8 && sk.len <= 127;
}

// Glob wildcard matcher supporting `*` (0 or more chars) and `?` (1 char).
fn wildcard_match(pat: const u8[:], text: const u8[:]) -> bool {
    var pi: i64 = 0;
    var ti: i64 = 0;
    var star_p: i64 = -1;
    var star_t: i64 = 0;
    while ti < text.len {
        if pi < pat.len && (pat[pi] == '?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len && pat[pi] == '*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if star_p >= 0 {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len && pat[pi] == '*' { pi += 1; }
    return pi == pat.len;
}

// Match a JSON field that may be either a single string or an array of strings against `target`.
fn json_str_or_array_matches(node: json::Node?, target: const u8[:]) -> bool {
    if !node { return false; }
    let s, ok = json::as_string(node);
    if ok {
        return wildcard_match(s, target);
    }
    var cur = node.first;
    while cur {
        let item, iok = json::as_string(cur);
        if iok && wildcard_match(item, target) {
            return true;
        }
        cur .= cur.next;
    }
    return false;
}

// Match Principal field in a Bucket Policy (`"*"`, `{"AWS": "*"}`, `{"AWS": "arn:aws:iam:::user/<ak>"}`, or `<ak>`).
fn principal_matches(stmt: json::Node?, access_key: const u8[:], is_anon: bool) -> bool {
    let p = json::member(stmt, "Principal");
    if !p { return true; } // IAM user policies omit Principal
    let ps, ok = json::as_string(p);
    if ok {
        if ps == "*" { return true; }
        if !is_anon && ps == access_key { return true; }
        return false;
    }
    let aws = json::member(p, "AWS");
    if !aws { return false; }
    if json_str_or_array_matches(aws, "*") { return true; }
    if is_anon { return false; }
    if json_str_or_array_matches(aws, access_key) { return true; }
    var arn: u8[>..] = [];
    format(arn, "arn:aws:iam:::user/", access_key);
    return json_str_or_array_matches(aws, arn[..]);
}

@kboot_ddd::ValueObject("PolicyCondCtx")
struct PolicyCondCtx {
    acl: u8[..63] = "",
    sse: u8[..31] = "",
    ssec_algo: u8[..31] = "",
}

fn cond_ctx_val(ctx: const PolicyCondCtx&, key: const u8[:]) -> const u8[:] {
    if key == "s3:x-amz-acl" { return ctx.acl[..]; }
    if key == "s3:x-amz-server-side-encryption" { return ctx.sse[..]; }
    if key == "s3:x-amz-server-side-encryption-customer-algorithm" { return ctx.ssec_algo[..]; }
    return "";
}

fn json_val_equals_str(node: json::Node?, target: const u8[:]) -> bool {
    if !node { return false; }
    let s, ok = json::as_string(node);
    if ok { return s == target; }
    var cur = node.first;
    while cur {
        let item, iok = json::as_string(cur);
        if iok && item == target { return true; }
        cur .= cur.next;
    }
    return false;
}

fn json_val_is_true(node: json::Node?) -> bool {
    if !node { return false; }
    let b, bok = json::as_bool(node);
    if bok { return b; }
    let s, sok = json::as_string(node);
    if sok { return s == "true" || s == "True" || s == "TRUE"; }
    return false;
}

fn eval_statement_condition(stmt: json::Node?, ctx: const PolicyCondCtx&) -> bool {
    let cond = json::member(stmt, "Condition");
    if !cond { return true; }
    var op = cond.first;
    while op {
        let op_name = op.key;
        var kv = op.first;
        while kv {
            let ck = kv.key;
            let actual = cond_ctx_val(ctx, ck);
            if op_name == "Null" {
                let want_null = json_val_is_true(kv);
                let is_null = actual.len == 0;
                if is_null != want_null { return false; }
            } else if op_name == "StringEquals" {
                if actual.len == 0 || !json_val_equals_str(kv, actual) { return false; }
            } else if op_name == "StringNotEquals" {
                if actual.len == 0 || json_val_equals_str(kv, actual) { return false; }
            } else if op_name == "StringLike" {
                if actual.len == 0 || !json_str_or_array_matches(kv, actual) { return false; }
            } else if op_name == "StringNotLike" {
                if actual.len == 0 || json_str_or_array_matches(kv, actual) { return false; }
            } else {
                // Unknown condition operator (e.g. IpAddress) does not match unconditionally
                return false;
            }
            kv .= kv.next;
        }
        op .= op.next;
    }
    return true;
}

// Validate bucket policy document structure (reject Allow + NotPrincipal per AWS S3 spec).
fn policy_doc_valid(policy_json: const u8[:]) -> bool {
    if policy_json.len == 0 { return true; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(policy_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    let stmts = json::member(doc, "Statement");
    if !stmts { return false; }
    var cur = stmts.first;
    while cur {
        let eff, eok = json::as_string(json::member(cur, "Effect"));
        if eok && eff == "Allow" && json::member(cur, "NotPrincipal") {
            return false;
        }
        cur .= cur.next;
    }
    return true;
}

// Policy evaluation result: 0 = no match, 1 = explicit Allow, -1 = explicit Deny.
fn eval_policy_doc_ex(policy_json: const u8[:], access_key: const u8[:], is_anon: bool,
                      action: const u8[:], resource_arn: const u8[:],
                      ctx: const PolicyCondCtx&) -> i32 {
    if policy_json.len == 0 { return 0; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(policy_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return 0; }
    let stmts = json::member(doc, "Statement");
    if !stmts { return 0; }

    var allowed = false;
    var cur = stmts.first;
    while cur {
        let eff, eok = json::as_string(json::member(cur, "Effect"));
        if eok {
            let act_ok = json_str_or_array_matches(json::member(cur, "Action"), action);
            let res_ok = json_str_or_array_matches(json::member(cur, "Resource"), resource_arn);
            let pri_ok = principal_matches(cur, access_key, is_anon);
            let cond_ok = eval_statement_condition(cur, ctx);
            if act_ok && res_ok && pri_ok && cond_ok {
                if eff == "Deny" {
                    return -1; // Explicit Deny always wins
                }
                if eff == "Allow" {
                    allowed = true;
                }
            }
        }
        cur .= cur.next;
    }
    return if allowed { 1 } else { 0 };
}

fn eval_policy_doc(policy_json: const u8[:], access_key: const u8[:], is_anon: bool,
                   action: const u8[:], resource_arn: const u8[:]) -> i32 {
    let empty_ctx = PolicyCondCtx { .. };
    return eval_policy_doc_ex(policy_json, access_key, is_anon, action, resource_arn, empty_ctx);
}

// Check if a Bucket Policy grants public (anonymous) access (used by PublicAccessBlock & PolicyStatus).
fn policy_grants_public_access(policy_json: const u8[:]) -> bool {
    if policy_json.len == 0 { return false; }
    var nodes: json::Node[>..] = [];
    var jbuf: u8[>..] = [];
    let doc, jerr = json::parse(policy_json, nodes, jbuf);
    if jerr.len > 0 || !doc { return false; }
    let stmts = json::member(doc, "Statement");
    if !stmts { return false; }
    var cur = stmts.first;
    while cur {
        let eff, eok = json::as_string(json::member(cur, "Effect"));
        if eok && eff == "Allow" && principal_matches(cur, "", true) && !json::member(cur, "Condition") {
            return true;
        }
        cur .= cur.next;
    }
    return false;
}

// Full S3 Authorization Gate with Policy Condition Context:
//  1. Explicit Deny in bucket policy applies EVEN to root/owner (except policy management & bucket delete recovery).
//  2. Root / admin role allowed otherwise.
//  3. Anonymous caller: denied if PublicAccessBlock restricts public buckets; otherwise allowed iff bucket policy allows.
//  4. IAM User: explicit Deny in either user policy or bucket policy -> DENY.
@kboot_ddd::Policy("s3", "authorize_action")
fn authorize_s3_ex(principal: const AuthPrincipal&, action: const u8[:],
                   bucket: const u8[:], key: const u8[:],
                   bucket_policy_json: const u8[:],
                   pab: const bucket_ctx::PublicAccessBlock&,
                   cond_ctx: const PolicyCondCtx&) -> bool {
    var arn: u8[>..] = [];
    if key.len > 0 {
        format(arn, "arn:aws:s3:::", bucket, "/", key);
    } else if bucket.len > 0 {
        format(arn, "arn:aws:s3:::", bucket);
    } else {
        arn.append("arn:aws:s3:::*");
    }

    if principal.is_root || (principal.authenticated && principal.role[..] == "admin") {
        // Explicit Deny in bucket policy applies even to bucket owner on S3 object/config ops
        // (keep policy management & DeleteBucket exempt so owner can always recover/cleanup!)
        let exempt = action == "s3:PutBucketPolicy" || action == "s3:DeleteBucketPolicy" ||
                     action == "s3:GetBucketPolicy" || action == "s3:DeleteBucket" ||
                     action == "s3:ListBucketVersions" || action == "s3:DeleteObject";
        if !exempt && bucket_policy_json.len > 0 {
            if eval_policy_doc_ex(bucket_policy_json, principal.access_key[..], false, action, arn[..], cond_ctx) == -1 {
                return false;
            }
        }
        return true;
    }

    if !principal.authenticated {
        if pab.restrict_public_buckets || pab.block_public_policy {
            return false;
        }
        let bres = eval_policy_doc_ex(bucket_policy_json, "", true, action, arn[..], cond_ctx);
        return bres == 1;
    }

    let ures = eval_policy_doc_ex(principal.policy_json[..], principal.access_key[..], false, action, arn[..], cond_ctx);
    if ures == -1 { return false; }
    let bres = eval_policy_doc_ex(bucket_policy_json, principal.access_key[..], false, action, arn[..], cond_ctx);
    if bres == -1 { return false; }
    if ures == 1 || bres == 1 { return true; }

    if principal.role[..] == "readwrite" { return true; }
    if principal.role[..] == "readonly" {
        return action == "s3:GetObject" || action == "s3:GetObjectVersion" ||
               action == "s3:ListBucket" || action == "s3:ListBucketVersions" ||
               action == "s3:ListAllMyBuckets" || action == "s3:GetBucketLocation" ||
               action == "s3:GetObjectTagging" || action == "s3:GetBucketTagging";
    }
    return false;
}

fn authorize_s3(principal: const AuthPrincipal&, action: const u8[:],
                bucket: const u8[:], key: const u8[:],
                bucket_policy_json: const u8[:],
                pab: const bucket_ctx::PublicAccessBlock&) -> bool {
    let empty_ctx = PolicyCondCtx { .. };
    return authorize_s3_ex(principal, action, bucket, key, bucket_policy_json, pab, empty_ctx);
}
