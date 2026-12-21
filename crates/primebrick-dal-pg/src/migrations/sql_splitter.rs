//! Patch-file SQL segmentation — faithful port of dal-pg sql-splitter.ts
//! (transcribed from the byte-proven python port
//! `primebrick-dal-py/src/primebrick_dal/migrations/sql_splitter.py`).
//!
//! The contract is behavioral: which statements execute inside the
//! engine-owned transaction, which run per-statement in autocommit, and how
//! legacy embedded BEGIN/COMMIT lines are stripped. Byte semantics, never
//! interpretation.

#[derive(Debug, Clone)]
pub struct PatchSegment {
    pub kind: SegmentKind,
    pub sql: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentKind {
    Tx,
    NoTx,
}

pub fn parse_patch_segments(raw: &str) -> Vec<PatchSegment> {
    // whole-file pragma: any line whose trim is exactly the marker
    let pragma = raw.lines().any(|l| l.trim() == "-- pb:no-transaction");
    let has_markers = raw.contains("-- pb:begin-no-transaction");
    if pragma && !has_markers {
        return vec![PatchSegment {
            kind: SegmentKind::NoTx,
            sql: raw.to_string(),
        }];
    }
    if !has_markers {
        return vec![PatchSegment {
            kind: SegmentKind::Tx,
            sql: raw.to_string(),
        }];
    }

    let mut segments: Vec<PatchSegment> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut kind = SegmentKind::Tx;

    macro_rules! flush {
        () => {
            let sql = std::mem::take(&mut cur).join("\n").trim().to_string();
            if !sql.is_empty() {
                segments.push(PatchSegment { kind, sql });
            }
        };
    }

    for line in raw.split('\n') {
        if line.trim() == "-- pb:begin-no-transaction" {
            flush!();
            kind = SegmentKind::NoTx;
            continue;
        }
        if line.trim() == "-- pb:end-no-transaction" {
            flush!();
            kind = SegmentKind::Tx;
            continue;
        }
        cur.push(line);
    }
    flush!();
    segments
}

fn strip_comments(s: &str) -> String {
    // remove -- line comments and /* */ block comments — the reference regex
    // semantics: comments never nest; the consumer (tx-control detection)
    // never sees string content that matters
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'-' && i + 1 < b.len() && b[i + 1] == b'-' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            let mut j = i + 2;
            while j + 1 < b.len() && !(b[j] == b'*' && b[j + 1] == b'/') {
                j += 1;
            }
            i = if j + 1 < b.len() { j + 2 } else { b.len() };
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

pub fn is_tx_control_statement(stmt: &str) -> bool {
    let s = strip_comments(stmt);
    let s = s.trim();
    // ^(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|ABORT)
    //   (\s+(WORK|TRANSACTION|AND\s+(NO\s+)?CHAIN))?\s*;?\s*$ — case-insens
    let upper = s.to_uppercase();
    let upper = upper.trim_end_matches(';').trim_end();
    for head in [
        "BEGIN",
        "START TRANSACTION",
        "COMMIT",
        "END",
        "ROLLBACK",
        "ABORT",
    ] {
        if let Some(rest) = upper.strip_prefix(head) {
            let rest = rest.trim();
            if rest.is_empty() {
                return true;
            }
            for tail in ["WORK", "TRANSACTION", "AND CHAIN", "AND NO CHAIN"] {
                if rest == tail {
                    return true;
                }
            }
        }
    }
    false
}

pub fn strip_tx_control(sql: &str) -> String {
    split_sql_statements(sql)
        .into_iter()
        .filter(|s| !is_tx_control_statement(s))
        .collect::<Vec<_>>()
        .join(";\n")
}

pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut stmts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let b = sql.as_bytes();
    let n = b.len();
    let mut i = 0;

    macro_rules! flush {
        () => {{
            let owned = std::mem::take(&mut cur);
            let s = owned.trim().to_string();
            if !s.is_empty() {
                // reference: drop pure-comment/whitespace fragments — a
                // fragment whose comment-stripped body is empty never ships
                let code_only = strip_comments(&s);
                if !code_only.trim().is_empty() {
                    stmts.push(s.clone());
                }
            }
        }};
    }

    while i < n {
        let ch = b[i];
        let nxt = if i + 1 < n { b[i + 1] } else { 0 };

        if ch == b'-' && nxt == b'-' {
            match sql[i..].find('\n') {
                Some(e) => i += e,
                None => i = n,
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            let end = sql[i + 2..].find("*/").map(|p| i + 2 + p);
            match end {
                Some(e) => {
                    cur.push_str(&sql[i..e + 2]);
                    i = e + 2;
                }
                None => {
                    cur.push_str(&sql[i..]);
                    i = n;
                }
            }
            continue;
        }
        if ch == b'\'' {
            let mut j = i + 1;
            while j < n {
                if b[j] == b'\'' {
                    if j + 1 < n && b[j + 1] == b'\'' {
                        j += 2;
                        continue;
                    }
                    break;
                }
                j += 1;
            }
            let end = if j < n { j + 1 } else { n };
            cur.push_str(&sql[i..end]);
            i = end;
            continue;
        }
        if ch == b'"' {
            let mut j = i + 1;
            while j < n {
                if b[j] == b'"' {
                    if j + 1 < n && b[j + 1] == b'"' {
                        j += 2;
                        continue;
                    }
                    break;
                }
                j += 1;
            }
            let end = if j < n { j + 1 } else { n };
            cur.push_str(&sql[i..end]);
            i = end;
            continue;
        }
        if ch == b'$' {
            // dollar-quote open: $$…$$ or $tag$…$tag$ (tag [a-zA-Z_][a-zA-Z0-9_]*)
            let rest = &sql[i..];
            let rb = rest.as_bytes();
            let mut k = 1;
            while k < rb.len() && (rb[k].is_ascii_alphanumeric() || rb[k] == b'_') {
                k += 1;
            }
            if k < rb.len() && rb[k] == b'$' {
                // candidate tag span rest[..=k]; first char must not be a digit
                let tag_ok = k == 1 || rb[1].is_ascii_alphabetic() || rb[1] == b'_';
                if tag_ok {
                    let tag = &rest[..=k];
                    if let Some(end) = rest[tag.len()..].find(tag) {
                        let close = tag.len() + end + tag.len();
                        cur.push_str(&rest[..close]);
                        i += close;
                        continue;
                    }
                    cur.push_str(rest);
                    i = n;
                    continue;
                }
            }
            cur.push(ch as char);
            i += 1;
            continue;
        }
        if ch == b';' {
            flush!();
            i += 1;
            continue;
        }
        cur.push(ch as char);
        i += 1;
    }
    flush!();
    stmts
}
