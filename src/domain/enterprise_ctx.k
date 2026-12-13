// Bounded Context: Enterprise Storage (Pure-K Lossless Compression, S3 Select SQL Engine,
// S3 Vectors Similarity Search, Event Notification Filter, Pool Lifecycle & STS Invariants)
// Strict DDD Domain Layer: zero I/O, zero SQL, zero HTTP, zero OS/FFI.

namespace enterprise_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.iam_ctx;

@kboot_ddd::BoundedContext("enterprise", "1.0")
struct EnterpriseContext {}

// ---------------------------------------------------------------------------
// 1. Pure-K Lossless Framed Compression (`KFSZ1`, LZ77-Sliding-Window + Raw Fallback)
// Format: "KFSZ1" (5B) | mode (1B: 0=raw, 1=lz) | orig_len (4B BE) | payload
//   In mode 1 (LZ token stream):
//     token byte b:
//       if (b & 0x80) == 0 : literal run of (b + 1) bytes (1..128)
//       if (b & 0x80) != 0 : back-reference match: len = ((b & 0x7F) + 3) (3..130),
//                            followed by 2-byte BE distance (1..4095)
// ---------------------------------------------------------------------------

let COMP_MAGIC: const u8[:] = "KFSZ1";

fn put_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xFF) as! u8);
    out.push(((v >> 16) & 0xFF) as! u8);
    out.push(((v >> 8) & 0xFF) as! u8);
    out.push((v & 0xFF) as! u8);
}

fn get_be32(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24) | ((b[off + 1] as u32) << 16) |
           ((b[off + 2] as u32) << 8) | b[off + 3];
}

fn flush_literals(src: const u8[:], start: i64, end: i64, out: u8[>..]&) {
    var p = start;
    while p < end {
        let take = if end - p > 128 { 128 } else { end - p };
        out.push((take - 1) as! u8);
        out.append(src[p..p + take]);
        p += take;
    }
}

fn compress_bytes(src: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(COMP_MAGIC);
    if src.len < 32 {
        out.push(0); // raw mode for tiny payloads
        put_be32(out, src.len as! u32);
        out.append(src);
        return;
    }

    var lz: u8[>..] = [];
    // Direct-mapped 4096-entry 3-byte hash table for fast O(N) LZ77 matching
    var ht: i64[4096] = [-1; 4096];
    var pos: i64 = 0;
    var lit_start: i64 = 0;

    while pos < src.len {
        var best_len: i64 = 0;
        var best_dist: i64 = 0;
        if pos + 3 <= src.len {
            let h = (((src[pos] as i64) * 2654435761 ^ ((src[pos + 1] as i64) << 8) ^ src[pos + 2]) >> 4) & 4095;
            let cand = ht[h];
            ht[h] = pos;
            if cand >= 0 && pos - cand >= 1 && pos - cand <= 4095 {
                let max_l = if src.len - pos < 130 { src.len - pos } else { 130 };
                var ml: i64 = 0;
                while ml < max_l && src[cand + ml] == src[pos + ml] {
                    ml += 1;
                }
                if ml >= 4 {
                    best_len = ml;
                    best_dist = pos - cand;
                }
            }
        }
        if best_len >= 4 {
            if pos > lit_start {
                flush_literals(src, lit_start, pos, lz);
            }
            lz.push((0x80 | (best_len - 3)) as! u8);
            lz.push(((best_dist >> 8) & 0xFF) as! u8);
            lz.push((best_dist & 0xFF) as! u8);
            pos += best_len;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }
    if pos > lit_start {
        flush_literals(src, lit_start, pos, lz);
    }

    // Automatically fall back to raw mode if LZ did not shrink payload
    if lz.len < src.len {
        out.push(1);
        put_be32(out, src.len as! u32);
        out.append(lz[..]);
    } else {
        out.push(0);
        put_be32(out, src.len as! u32);
        out.append(src);
    }
}

fn is_compressed_frame(data: const u8[:]) -> bool {
    return data.len >= 10 && starts_with(data, COMP_MAGIC);
}

fn decompress_bytes(data: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    if data.len < 10 || !starts_with(data, COMP_MAGIC) {
        return kboot_ddd::err_invariant("bad_comp_frame", "missing KFSZ1 header");
    }
    let mode = data[5];
    let orig_len = get_be32(data, 6) as i64;
    if orig_len < 0 || orig_len > 134217728 {
        return kboot_ddd::err_invariant("bad_comp_len", "invalid compressed original length");
    }
    let body = data[10..];
    if mode == 0 {
        if body.len != orig_len {
            return kboot_ddd::err_invariant("bad_comp_raw", "raw frame length mismatch");
        }
        out.append(body);
        return kboot_ddd::ok_err();
    }
    if mode != 1 {
        return kboot_ddd::err_invariant("bad_comp_mode", "unknown compression mode");
    }
    var p: i64 = 0;
    while p < body.len {
        let tok = body[p];
        p += 1;
        if (tok & 0x80) == 0 {
            let l = (tok as i64) + 1;
            if p + l > body.len || out.len + l > orig_len {
                return kboot_ddd::err_invariant("bad_comp_lit", "truncated literal run");
            }
            out.append(body[p..p + l]);
            p += l;
        } else {
            let l = ((tok & 0x7F) as i64) + 3;
            if p + 2 > body.len {
                return kboot_ddd::err_invariant("bad_comp_dist", "truncated match distance");
            }
            let dist = ((body[p] as i64) << 8) | body[p + 1];
            p += 2;
            if dist <= 0 || dist > out.len || out.len + l > orig_len {
                return kboot_ddd::err_invariant("bad_comp_backref", "out-of-bounds LZ back-reference");
            }
            for _ in l {
                let b = out[out.len - dist];
                out.push(b);
            }
        }
    }
    if out.len != orig_len {
        out.clear();
        return kboot_ddd::err_invariant("bad_comp_size", "decompressed length mismatch");
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 2. Pure-K S3 Select SQL-over-CSV & JSONL Query Engine
// Supports: SELECT * | col1, col2 | COUNT(*) | SUM(col) | MIN(col) | MAX(col)
//           FROM S3Object [AS s] [WHERE cond [AND|OR cond]] [LIMIT N]
// ---------------------------------------------------------------------------

struct SelectCell {
    val: u8[..255] = "",
}

struct SelectPred {
    col: u8[..63] = "",
    op: u8[..7] = "", // =, !=, >, >=, <, <=, LIKE
    rhs: u8[..255] = "",
    is_num: bool = false,
    rhs_num: i64 = 0,
    join_or: bool = false,
}

struct SelectQuery {
    select_all: bool = false,
    agg_kind: u8[..7] = "", // "", COUNT, SUM, MIN, MAX
    agg_col: u8[..63] = "",
    cols: SelectCell[16] = [SelectCell { .. }; 16],
    col_count: i64 = 0,
    preds: SelectPred[8] = [SelectPred { .. }; 8],
    pred_count: i64 = 0,
    limit: i64 = -1,
}

fn ci_find(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    if needle.len > hay.len { return -1; }
    for i in hay.len - needle.len + 1 {
        var ok = true;
        for j in needle.len {
            var a = hay[i + j]; var b = needle[j];
            if a >= 'A' && a <= 'Z' { a += 32; }
            if b >= 'A' && b <= 'Z' { b += 32; }
            if a != b { ok = false; break; }
        }
        if ok { return i; }
    }
    return -1;
}

fn strip_alias(raw: const u8[:]) -> const u8[:] {
    let s = trim(raw);
    let dot = find(s, ".");
    if dot >= 0 && dot + 1 < s.len {
        return trim(s[dot + 1..]);
    }
    return s;
}

fn unquote_sql(raw: const u8[:]) -> const u8[:] {
    let s = trim(raw);
    if s.len >= 2 && ((s[0] == '\'' && s[s.len - 1] == '\'') || (s[0] == '"' && s[s.len - 1] == '"')) {
        return s[1..s.len - 1];
    }
    return s;
}

fn parse_one_pred(expr: const u8[:], join_or: bool, out: SelectPred&) -> bool {
    let s = trim(expr);
    let ops: const u8[:][7] = ["!=", ">=", "<=", "=", ">", "<", " like "];
    let norm_ops: const u8[:][7] = ["!=", ">=", "<=", "=", ">", "<", "LIKE"];
    for oi in 7 {
        let idx = if oi == 6 { ci_find(s, ops[oi]) } else { find(s, ops[oi]) };
        if idx > 0 {
            let lhs = strip_alias(s[..idx]);
            let rhs_raw = trim(s[idx + ops[oi].len..]);
            let rhs_uq = unquote_sql(rhs_raw);
            let n, is_n = parse_int(rhs_uq, 10);
            let was_quoted = rhs_raw.len >= 2 && (rhs_raw[0] == '\'' || rhs_raw[0] == '"');
            out = SelectPred {
                col: kboot_ddd::clip(lhs, 63),
                op: kboot_ddd::clip(norm_ops[oi], 7),
                rhs: kboot_ddd::clip(rhs_uq, 255),
                is_num: is_n && !was_quoted,
                rhs_num: n,
                join_or: join_or,
            };
            return true;
        }
    }
    return false;
}

fn parse_select_sql(sql_in: const u8[:], q: SelectQuery&) -> kboot_ddd::DomainError {
    q = SelectQuery { .. };
    let sql = trim(sql_in);
    let sel_i = ci_find(sql, "select ");
    let frm_i = ci_find(sql, " from ");
    if sel_i != 0 || frm_i <= 7 {
        return kboot_ddd::err_validation("ParseExpectedSelect", "S3 Select SQL must start with SELECT ... FROM S3Object");
    }
    let proj = trim(sql[7..frm_i]);
    if proj == "*" {
        q.select_all = true;
    } else if ci_find(proj, "count(") == 0 {
        q.agg_kind = "COUNT";
    } else if ci_find(proj, "sum(") == 0 || ci_find(proj, "min(") == 0 || ci_find(proj, "max(") == 0 {
        let lp = find(proj, "(");
        let rp = find(proj, ")");
        if lp < 0 || rp <= lp + 1 { return kboot_ddd::err_validation("ParseSql", "invalid aggregate expression"); }
        if ci_find(proj, "sum(") == 0 { q.agg_kind = "SUM"; }
        else if ci_find(proj, "min(") == 0 { q.agg_kind = "MIN"; }
        else { q.agg_kind = "MAX"; }
        q.agg_col = kboot_ddd::clip(strip_alias(proj[lp + 1..rp]), 63);
    } else {
        var pos: i64 = 0;
        while pos < proj.len && q.col_count < 16 {
            let cm = find(proj[pos..], ",");
            let end = if cm < 0 { proj.len } else { pos + cm };
            let col = strip_alias(proj[pos..end]);
            if col.len > 0 {
                q.cols[q.col_count] = SelectCell { val: kboot_ddd::clip(col, 255) };
                q.col_count += 1;
            }
            if cm < 0 { break; }
            pos = end + 1;
        }
    }

    var rest = sql[frm_i + 6..];
    let lim_i = ci_find(rest, " limit ");
    if lim_i >= 0 {
        let lim_s = trim(rest[lim_i + 7..]);
        let lv, ok = parse_int(lim_s, 10);
        if ok && lv >= 0 { q.limit = lv; }
        rest = rest[..lim_i];
    }

    let wh_i = ci_find(rest, " where ");
    if wh_i >= 0 {
        var wexpr = trim(rest[wh_i + 7..]);
        var next_or = false;
        while wexpr.len > 0 && q.pred_count < 8 {
            let ia = ci_find(wexpr, " and ");
            let io = ci_find(wexpr, " or ");
            var cut: i64 = -1;
            var step: i64 = 0;
            var cur_is_or = false;
            if ia >= 0 && (io < 0 || ia < io) {
                cut = ia; step = 5; cur_is_or = false;
            } else if io >= 0 {
                cut = io; step = 4; cur_is_or = true;
            }
            let chunk = if cut >= 0 { wexpr[..cut] } else { wexpr };
            var pred = SelectPred { .. };
            if !parse_one_pred(chunk, next_or, pred) {
                return kboot_ddd::err_validation("ParseWhere", "unsupported WHERE predicate");
            }
            q.preds[q.pred_count] = pred;
            q.pred_count += 1;
            if cut < 0 { break; }
            next_or = cur_is_or;
            wexpr = trim(wexpr[cut + step..]);
        }
    }
    return kboot_ddd::ok_err();
}

fn split_csv_line(line: const u8[:], delim: u8, cells: SelectCell[32]&) -> i64 {
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos <= line.len && cnt < 32 {
        var end = pos;
        while end < line.len && line[end] != delim { end += 1; }
        cells[cnt] = SelectCell { val: kboot_ddd::clip(trim(line[pos..end]), 255) };
        cnt += 1;
        pos = end + 1;
    }
    return cnt;
}

fn lookup_csv_col(col_name: const u8[:], headers: const SelectCell[32]&, hdr_cnt: i64,
                  row: const SelectCell[32]&, row_cnt: i64) -> const u8[:] {
    // Support positional `_1`, `_2`, ...
    if col_name.len >= 2 && col_name[0] == '_' {
        let idx, ok = parse_int(col_name[1..], 10);
        if ok && idx >= 1 && idx <= row_cnt {
            return row[idx - 1].val[..];
        }
    }
    for i in hdr_cnt {
        if headers[i].val[..] == col_name && i < row_cnt {
            return row[i].val[..];
        }
    }
    return "";
}

fn eval_like(pat: const u8[:], val: const u8[:]) -> bool {
    // Convert SQL `%` -> `*`, `_` -> `?` and reuse wildcard_match
    var g: u8[>..] = [];
    for c in pat {
        if c == '%' { g.push('*'); }
        else if c == '_' { g.push('?'); }
        else { g.push(c); }
    }
    return iam_ctx::wildcard_match(g[..], val);
}

fn eval_pred_val(val: const u8[:], p: const SelectPred&) -> bool {
    let op = p.op[..];
    if op == "LIKE" { return eval_like(p.rhs[..], val); }
    if p.is_num {
        let vn, ok = parse_int(trim(val), 10);
        if !ok { return false; }
        if op == "=" { return vn == p.rhs_num; }
        if op == "!=" { return vn != p.rhs_num; }
        if op == ">" { return vn > p.rhs_num; }
        if op == ">=" { return vn >= p.rhs_num; }
        if op == "<" { return vn < p.rhs_num; }
        if op == "<=" { return vn <= p.rhs_num; }
        return false;
    }
    if op == "=" { return val == p.rhs[..]; }
    if op == "!=" { return val != p.rhs[..]; }
    return false;
}

// Execute S3 Select SQL against CSV (`is_json = false`) or JSONL (`is_json = true`).
fn s3_select_exec(data: const u8[:], sql: const u8[:], is_json_in: bool,
                  has_csv_header: bool, out_json: bool,
                  out: u8[>..]&, rows_scanned: i64&, rows_matched: i64&) -> kboot_ddd::DomainError {
    out.clear();
    rows_scanned = 0;
    rows_matched = 0;
    var q = SelectQuery { .. };
    let perr = parse_select_sql(sql, q);
    if kboot_ddd::is_err(perr) { return perr; }

    var headers: SelectCell[32] = [SelectCell { .. }; 32];
    var hdr_cnt: i64 = 0;
    var agg_count: i64 = 0;
    var agg_sum: i64 = 0;
    var agg_min: i64 = 0;
    var agg_max: i64 = 0;
    var has_agg_val = false;

    var pos: i64 = 0;
    var line_no: i64 = 0;
    while pos < data.len {
        var end = pos;
        while end < data.len && data[end] != '\n' { end += 1; }
        var line = data[pos..end];
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[..line.len - 1]; }
        pos = end + 1;
        if trim(line).len == 0 { continue; }

        if !is_json_in && has_csv_header && line_no == 0 {
            hdr_cnt = split_csv_line(line, ',', headers);
            line_no += 1;
            continue;
        }
        line_no += 1;
        rows_scanned += 1;

        var cells: SelectCell[32] = [SelectCell { .. }; 32];
        var cell_cnt: i64 = 0;
        var jnodes: json::Node[>..] = [];
        var jbuf: u8[>..] = [];
        var jroot: json::Node? = null;
        if is_json_in {
            let r, je = json::parse(line, jnodes, jbuf);
            if je.len > 0 || !r { continue; }
            jroot .= r;
        } else {
            cell_cnt = split_csv_line(line, ',', cells);
        }

        // Evaluate WHERE predicates
        var matched = true;
        if q.pred_count > 0 {
            for pi in q.pred_count {
                let pr = q.preds[pi];
                var vbuf: u8[>..] = [];
                if is_json_in {
                    let fld = json::member(jroot, pr.col[..]);
                    let sv, sok = json::as_string(fld);
                    if sok { vbuf.append(sv); }
                    else {
                        let iv, iok = json::as_i64(fld);
                        if iok { format(vbuf, iv); }
                    }
                } else {
                    vbuf.append(lookup_csv_col(pr.col[..], headers, hdr_cnt, cells, cell_cnt));
                }
                let ok_p = eval_pred_val(vbuf[..], pr);
                if pi == 0 { matched = ok_p; }
                else if pr.join_or { matched = matched || ok_p; }
                else { matched = matched && ok_p; }
            }
        }
        if !matched { continue; }
        rows_matched += 1;

        if q.agg_kind.len > 0 {
            agg_count += 1;
            if q.agg_kind[..] != "COUNT" {
                var vbuf: u8[>..] = [];
                if is_json_in {
                    let iv, iok = json::as_i64(json::member(jroot, q.agg_col[..]));
                    if iok { format(vbuf, iv); }
                } else {
                    vbuf.append(lookup_csv_col(q.agg_col[..], headers, hdr_cnt, cells, cell_cnt));
                }
                let nv, nok = parse_int(trim(vbuf[..]), 10);
                if nok {
                    agg_sum += nv;
                    if !has_agg_val { agg_min = nv; agg_max = nv; has_agg_val = true; }
                    else {
                        if nv < agg_min { agg_min = nv; }
                        if nv > agg_max { agg_max = nv; }
                    }
                }
            }
            continue;
        }

        if q.limit >= 0 && rows_matched > q.limit {
            rows_matched -= 1;
            break;
        }

        if q.select_all {
            out.append(line);
            out.push('\n');
        } else if out_json {
            out.push('{');
            for ci in q.col_count {
                if ci > 0 { out.push(','); }
                let cn = q.cols[ci].val[..];
                json::format_string(out, cn);
                out.push(':');
                if is_json_in {
                    let fld = json::member(jroot, cn);
                    let sv, sok = json::as_string(fld);
                    if sok { json::format_string(out, sv); }
                    else {
                        let iv, iok = json::as_i64(fld);
                        if iok { format(out, iv); } else { out.append("null"); }
                    }
                } else {
                    json::format_string(out, lookup_csv_col(cn, headers, hdr_cnt, cells, cell_cnt));
                }
            }
            out.append("}\n");
        } else {
            for ci in q.col_count {
                if ci > 0 { out.push(','); }
                let cn = q.cols[ci].val[..];
                if is_json_in {
                    let fld = json::member(jroot, cn);
                    let sv, sok = json::as_string(fld);
                    if sok { out.append(sv); }
                    else {
                        let iv, iok = json::as_i64(fld);
                        if iok { format(out, iv); }
                    }
                } else {
                    out.append(lookup_csv_col(cn, headers, hdr_cnt, cells, cell_cnt));
                }
            }
            out.push('\n');
        }
    }

    if q.agg_kind.len > 0 {
        let v = if q.agg_kind[..] == "COUNT" { agg_count }
                else if q.agg_kind[..] == "SUM" { agg_sum }
                else if q.agg_kind[..] == "MIN" { agg_min }
                else { agg_max };
        if out_json {
            format(out, "{\"_1\":", v, "}\n");
        } else {
            format(out, v, "\n");
        }
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 3. S3 Vectors Similarity Math (Exact Cosine & Euclidean Distance)
// ---------------------------------------------------------------------------

fn parse_f64_num(raw: const u8[:]) -> f64, bool {
    let s = trim(raw);
    if s.len == 0 { return 0.0, false; }
    var i: i64 = 0;
    var neg = false;
    if s[0] == '-' { neg = true; i = 1; }
    else if s[0] == '+' { i = 1; }
    if i >= s.len { return 0.0, false; }
    var val: f64 = 0.0;
    var seen_digit = false;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        val = val * 10.0 + (s[i] - '0');
        seen_digit = true;
        i += 1;
    }
    if i < s.len && s[i] == '.' {
        i += 1;
        var scale: f64 = 0.1;
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            val = val + (s[i] - '0') * scale;
            scale = scale * 0.1;
            seen_digit = true;
            i += 1;
        }
    }
    if !seen_digit || i != s.len { return 0.0, false; }
    return if neg { -val } else { val }, true;
}

fn parse_f64_vec(csv: const u8[:], out: f64[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < csv.len {
        let cm = find(csv[pos..], ",");
        let end = if cm < 0 { csv.len } else { pos + cm };
        let tok = trim(csv[pos..end]);
        if tok.len > 0 {
            let v, ok = parse_f64_num(tok);
            if !ok { out.clear(); return false; }
            out.push(v);
        }
        if cm < 0 { break; }
        pos = end + 1;
    }
    return out.len > 0;
}

fn vector_distance(metric: const u8[:], a: const f64[:], b: const f64[:]) -> f64 {
    if a.len != b.len || a.len == 0 { return 1000000.0; }
    if metric == "euclidean" {
        var sum: f64 = 0.0;
        for i in a.len {
            let d = a[i] - b[i];
            sum = sum + d * d;
        }
        return sum;
    }
    // Cosine distance = 1.0 - (a . b) / (||a|| * ||b||)
    var dot: f64 = 0.0;
    var na: f64 = 0.0;
    var nb: f64 = 0.0;
    for i in a.len {
        dot = dot + a[i] * b[i];
        na = na + a[i] * a[i];
        nb = nb + b[i] * b[i];
    }
    if na <= 0.0 || nb <= 0.0 { return 1.0; }
    // Pure Newton-Raphson sqrt so domain stays 0-FFI pure K
    var sa = na;
    var sb = nb;
    for _ in 12 {
        sa = 0.5 * (sa + na / sa);
        sb = 0.5 * (sb + nb / sb);
    }
    return 1.0 - (dot / (sa * sb));
}

// ---------------------------------------------------------------------------
// 4. Event Notification Filter & Pool Decommission / STS Invariants
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("NotificationRule")
struct NotificationRule {
    id: u8[..127] = "",
    event_pattern: u8[..63] = "s3:ObjectCreated:*",
    prefix: u8[..255] = "",
    suffix: u8[..127] = "",
    webhook_url: u8[..511] = "",
}

fn notification_matches(r: const NotificationRule&, event_name: const u8[:], key: const u8[:]) -> bool {
    if !iam_ctx::wildcard_match(r.event_pattern[..], event_name) { return false; }
    if r.prefix.len > 0 && !starts_with(key, r.prefix[..]) { return false; }
    if r.suffix.len > 0 && !ends_with(key, r.suffix[..]) { return false; }
    return true;
}

// Pool Decommission Safety Guard (anchored in DistributedShardAndPoolDecommission.tla)
@kboot_ddd::Invariant("pool_decommission_guard")
fn spec_pool_can_start_decommission(pool_status: const u8[:], other_active_pools: i64) -> kboot_ddd::SpecResult {
    if pool_status != "Active" {
        return kboot_ddd::spec_fail("pool must be Active to start decommission");
    }
    if other_active_pools < 1 {
        return kboot_ddd::spec_fail("cannot decommission the last active storage pool");
    }
    return kboot_ddd::spec_ok();
}

@kboot_ddd::Invariant("pool_retire_guard")
fn spec_pool_can_retire(pool_status: const u8[:], unmigrated_objects: i64) -> kboot_ddd::SpecResult {
    if pool_status != "Draining" {
        return kboot_ddd::spec_fail("pool must be Draining before retirement");
    }
    if unmigrated_objects > 0 {
        return kboot_ddd::spec_fail("cannot retire pool while unmigrated objects remain");
    }
    return kboot_ddd::spec_ok();
}

// STS Session Validity Guard (anchored in StsSessionAndKmsEnvelope.tla)
@kboot_ddd::Invariant("sts_session_valid")
fn spec_sts_session_valid(revoked: bool, expires_at_sec: i64, now_sec: i64) -> kboot_ddd::SpecResult {
    if revoked {
        return kboot_ddd::spec_fail("STS session has been revoked");
    }
    if now_sec > expires_at_sec {
        return kboot_ddd::spec_fail("STS temporary credentials expired");
    }
    return kboot_ddd::spec_ok();
}
