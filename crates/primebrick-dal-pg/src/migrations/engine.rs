//! Migration engine — faithful port of dal-pg engine.ts (transcribed from
//! the byte-proven python port `primebrick-dal-py/src/primebrick_dal/migrations/engine.py`).
//!
//! Guarantees (verbatim from the reference):
//! - one reserved connection for BEGIN/patch/registry/COMMIT — a patch is
//!   applied-and-registered atomically, or not at all;
//! - pg advisory lock is session-scoped — a crash releases it, no zombies;
//! - ordering is total (filename sort) — the runner stops at the first
//!   blocking failure or `pending_review` gate;
//! - provenance: only manifest-listed files whose sha matches are eligible.
//!
//! Driver doctrine: tokio-postgres in autocommit (no explicit transaction
//! object) gives the engine raw transaction control via manual BEGIN/COMMIT
//! statements, matching node-pg simple-query semantics; server error text is
//! extracted from `DbError::message()` — the bare primary message, never the
//! decorated display.

use std::path::Path;
use std::time::Instant;

use sha2::Digest;

use crate::migrations::manifest::{
    MANIFEST_FILENAME, TrustedKey, load_keyring, load_manifest, verify_manifest,
};
use crate::migrations::patch_registry::{PATCH_REGISTRY_TABLE, patch_registry_ddl};
use crate::migrations::sql_splitter::{
    SegmentKind, is_tx_control_statement, parse_patch_segments, split_sql_statements,
    strip_tx_control,
};

pub fn patch_name_from_filename(filename: &str) -> String {
    // strip a trailing .sql case-insensitively
    if filename.len() >= 4 && filename[filename.len() - 4..].eq_ignore_ascii_case(".sql") {
        filename[..filename.len() - 4].to_string()
    } else {
        filename.to_string()
    }
}

pub fn sha256_hex(body: &str) -> String {
    let mut h = sha2::Sha256::new();
    h.update(body.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn normalize_patch_eol(body: &str) -> String {
    // \r\n? → \n — verbatim the reference regex
    body.replace("\r\n", "\n").replace('\r', "\n")
}

/// Extract the bare server message per the pg-driver-error-text divergence
/// chapter — `DbError::message()` is the primary diagnostic, never the
/// decorated display.
pub fn bare_server_message(err: &(dyn std::error::Error + 'static)) -> String {
    if let Some(pg) = err.downcast_ref::<tokio_postgres::Error>()
        && let Some(db) = pg.as_db_error()
    {
        return db.message().to_string();
    }
    err.to_string()
}

#[derive(Debug, Default)]
pub struct MigrationRunResult {
    pub mode: String,
    pub degraded: bool,
    pub applied: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub pending_review: Vec<String>,
    pub skipped: Vec<String>,
    pub security_events: Vec<String>,
    pub next_mode: Option<String>,
}

impl MigrationRunResult {
    fn new() -> Self {
        MigrationRunResult {
            mode: "apply".to_string(),
            ..Default::default()
        }
    }
}

#[derive(Debug)]
pub struct PatchFile {
    pub filename: String,
    pub patch_name: String,
    pub raw: String,
    pub sha256: String,
    pub sha256_raw: String,
    pub requires_review: bool,
    pub no_transaction: bool,
    pub no_audit_trail: bool,
}

pub fn parse_patch_pragmas(raw: &str) -> (bool, bool, bool) {
    let mut requires_review = false;
    let mut no_transaction = false;
    let mut no_audit_trail = false;
    for line in raw.split('\n').take(40) {
        // ^\s*--\s*pb:([a-z-]+)(\s+(\S+))? — hand-scanned (regex crate never
        // admitted; the pragma grammar is fixed-width keywords)
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("--") {
            let rest = rest.trim_start();
            if let Some(pragma) = rest.strip_prefix("pb:") {
                let word: String = pragma
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                    .collect();
                match word.as_str() {
                    "requires-review" => requires_review = true,
                    "no-transaction" => no_transaction = true,
                    "no-audit-trail" => no_audit_trail = true,
                    _ => {}
                }
            }
        }
    }
    (requires_review, no_transaction, no_audit_trail)
}

// ── translation-key grammar enforcement (reference engine.ts:128-249) ──────

fn key_grammar_ok(key: &str) -> bool {
    // ^[a-z0-9_]+(\.[a-z0-9_]+)+$
    let segs: Vec<&str> = key.split('.').collect();
    if segs.len() < 2 {
        return false;
    }
    segs.iter().all(|s| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    })
}

fn translation_key_ns(schema: &str) -> &str {
    if schema == "public" { "app" } else { schema }
}

/// Hand-scanned equivalent of the reference TX_INSERT regex:
/// `\bINSERT\s+INTO\s+"?(\w+)"?\s*\.\s*"?translations"?\s*\(([^)]*)\)\s*VALUES`
/// (regex crate never admitted — ledgered in RS-W07). Yields
/// (schema, columns, end-of-match offset) per hit, case-insensitive.
fn scan_translation_inserts(raw: &str) -> Vec<(String, String, usize)> {
    let lower = raw.to_lowercase();
    let b = lower.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        // find INSERT at a word boundary
        if lower[i..].starts_with("insert")
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'_')
        {
            let mut j = i + 6;
            if j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                i += 1;
                continue;
            }
            // \s+into\s+
            let skip_ws = |mut k: usize| -> usize {
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                k
            };
            if !b[j].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            j = skip_ws(j);
            if !lower[j..].starts_with("into") {
                i += 1;
                continue;
            }
            j += 4;
            if j >= b.len() || !b[j].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            j = skip_ws(j);
            // optional quote, schema word, optional quote
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            let ws = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            if j == ws {
                i += 1;
                continue;
            }
            let schema = lower[ws..j].to_string();
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            j = skip_ws(j);
            if j >= b.len() || b[j] != b'.' {
                i += 1;
                continue;
            }
            j += 1;
            j = skip_ws(j);
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            if !lower[j..].starts_with("translations") {
                i += 1;
                continue;
            }
            j += 12;
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            j = skip_ws(j);
            if j >= b.len() || b[j] != b'(' {
                i += 1;
                continue;
            }
            j += 1;
            let cs = j;
            while j < b.len() && b[j] != b')' {
                j += 1;
            }
            if j >= b.len() {
                i += 1;
                continue;
            }
            let cols = raw[cs..j].to_string();
            j += 1;
            j = skip_ws(j);
            if !lower[j..].starts_with("values") {
                i += 1;
                continue;
            }
            j += 6;
            out.push((schema, cols, j));
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn split_tuple_body(body: &str) -> Vec<String> {
    let mut cols: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let b: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        if in_str {
            cur.push(ch);
            if ch == '\'' {
                if i + 1 < b.len() && b[i + 1] == '\'' {
                    cur.push('\'');
                    i += 1;
                } else {
                    in_str = false;
                }
            }
        } else if ch == '\'' {
            in_str = true;
            cur.push(ch);
        } else if ch == ',' {
            cols.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
        i += 1;
    }
    cols.push(cur);
    cols
}

fn value_tuples(raw: &str, start: usize) -> Vec<String> {
    let b = raw.as_bytes();
    let mut i = start;
    let mut out = Vec::new();
    while i < b.len() && b[i] != b';' {
        if b[i] == b'-' && i + 1 < b.len() && b[i + 1] == b'-' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'(' {
            let mut depth = 1;
            let mut j = i + 1;
            let mut in_str = false;
            while j < b.len() && depth > 0 {
                let ch = b[j];
                if in_str {
                    if ch == b'\'' {
                        if j + 1 < b.len() && b[j + 1] == b'\'' {
                            j += 1;
                        } else {
                            in_str = false;
                        }
                    }
                } else if ch == b'\'' {
                    in_str = true;
                } else if ch == b'(' {
                    depth += 1;
                } else if ch == b')' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth == 0 {
                out.push(raw[i + 1..j - 1].to_string());
                i = j;
                continue;
            }
            break;
        }
        i += 1;
    }
    out
}

fn unquote_sql(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() < 2 || !t.starts_with('\'') || !t.ends_with('\'') {
        return None;
    }
    Some(t[1..t.len() - 1].replace("''", "'"))
}

pub fn assert_translation_key_grammar(f: &PatchFile) -> Result<(), String> {
    let mut bad: Vec<String> = Vec::new();
    let mut check = |schema: &str, key: Option<String>| {
        let Some(key) = key else { return };
        let ns = translation_key_ns(schema);
        if !key_grammar_ok(&key) {
            bad.push(format!(
                "'{key}' — segments must be lowercase snake_case, ≥2 dot-separated ([a-z0-9_]+)"
            ));
        } else if !key.starts_with(&format!("{ns}.")) {
            bad.push(format!(
                "'{key}' — keys seeded into {schema}.translations must start with '{ns}.'"
            ));
        }
    };

    for (schema, cols_raw, end) in scan_translation_inserts(&f.raw) {
        let cols: Vec<String> = cols_raw
            .split(',')
            .map(|c| c.trim().trim_matches('"').to_string())
            .collect();
        let Some(key_idx) = cols.iter().position(|c| c == "key") else {
            continue;
        };
        for body in value_tuples(&f.raw, end) {
            let parts = split_tuple_body(&body);
            let cell = if key_idx < parts.len() {
                parts[key_idx].clone()
            } else {
                String::new()
            };
            check(&schema, unquote_sql(&cell));
        }
    }
    // TX_UPDATE_SET_KEY — hand-scanned equivalent of the reference regex
    let lower = f.raw.to_lowercase();
    let b = lower.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if lower[i..].starts_with("update")
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'_')
        {
            let mut j = i + 6;
            if j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                i += 1;
                continue;
            }
            let skip_ws = |mut k: usize| -> usize {
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                k
            };
            j = skip_ws(j);
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            let ws = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            if j == ws {
                i += 1;
                continue;
            }
            let schema = lower[ws..j].to_string();
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            j = skip_ws(j);
            if j >= b.len() || b[j] != b'.' {
                i += 1;
                continue;
            }
            j += 1;
            j = skip_ws(j);
            if j < b.len() && b[j] == b'"' {
                j += 1;
            }
            if !lower[j..].starts_with("translations") {
                i += 1;
                continue;
            }
            // [^;]*? SET [^;]*? key \s*=\s*'...' — lazy scan within statement
            let stmt_end = lower[j..].find(';').map(|p| j + p).unwrap_or(b.len());
            let stmt = &lower[j..stmt_end];
            if let Some(set_pos) = stmt.find("set")
                && let Some(key_pos) = stmt[set_pos..].find("key")
            {
                let after = &stmt[set_pos + key_pos + 3..];
                let after = after.trim_start();
                if let Some(after) = after.strip_prefix('=') {
                    let after = after.trim_start();
                    if after.starts_with('\'') {
                        // capture the quoted literal with '' escape semantics
                        let ab = after.as_bytes();
                        let mut k = 1;
                        let mut lit = String::new();
                        while k < ab.len() {
                            if ab[k] == b'\'' {
                                if k + 1 < ab.len() && ab[k + 1] == b'\'' {
                                    lit.push('\'');
                                    k += 2;
                                    continue;
                                }
                                break;
                            }
                            lit.push(ab[k] as char);
                            k += 1;
                        }
                        check(&schema, Some(lit));
                    }
                }
            }
            i = stmt_end;
            continue;
        }
        i += 1;
    }

    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "db-migration: {} writes malformed/mis-scoped translation key(s): {} — grammar '^<ns>(.[a-z0-9_]+)+$', ns = the schema's owning namespace",
            f.filename,
            bad.join("; ")
        ))
    }
}

// ── seed audit-trail enforcement (reference engine.ts:116-127, 251-282) ────

/// Hand-scanned equivalent of SEED_TARGET:
/// `\bINSERT\s+INTO\s+"?(\w+)"?\s*\.\s*"?(\w+)"?` — yields (schema, table).
fn scan_seed_targets(raw: &str) -> Vec<(String, String)> {
    let lower = raw.to_lowercase();
    let b = lower.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let skip_ws = |mut k: usize| -> usize {
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        k
    };
    fn read_word(b: &[u8], lower: &str, j: &mut usize) -> Option<String> {
        if *j < b.len() && b[*j] == b'"' {
            *j += 1;
        }
        let ws = *j;
        while *j < b.len() && (b[*j].is_ascii_alphanumeric() || b[*j] == b'_') {
            *j += 1;
        }
        if *j == ws {
            return None;
        }
        let w = lower[ws..*j].to_string();
        if *j < b.len() && b[*j] == b'"' {
            *j += 1;
        }
        Some(w)
    }
    while i < b.len() {
        if lower[i..].starts_with("insert")
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'_')
        {
            let mut j = i + 6;
            if j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                i += 1;
                continue;
            }
            if j >= b.len() || !b[j].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            j = skip_ws(j);
            if !lower[j..].starts_with("into") {
                i += 1;
                continue;
            }
            j += 4;
            if j >= b.len() || !b[j].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            j = skip_ws(j);
            let Some(schema) = read_word(b, &lower, &mut j) else {
                i += 1;
                continue;
            };
            j = skip_ws(j);
            if j >= b.len() || b[j] != b'.' {
                i += 1;
                continue;
            }
            j += 1;
            j = skip_ws(j);
            let Some(table) = read_word(b, &lower, &mut j) else {
                i += 1;
                continue;
            };
            out.push((schema, table));
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

pub async fn assert_seed_audit_trail(
    conn: &tokio_postgres::Client,
    f: &PatchFile,
) -> Result<(), String> {
    let mut targets: Vec<(String, String)> = Vec::new(); // (fq, audit_fq)
    for (schema, table) in scan_seed_targets(&f.raw) {
        if table.ends_with("_audit") || table == PATCH_REGISTRY_TABLE {
            continue;
        }
        let fq = format!("{schema}.{table}");
        if targets.iter().any(|(t, _)| t == &fq) {
            continue;
        }
        targets.push((fq, format!("{schema}.{table}_audit")));
    }
    if targets.is_empty() {
        return Ok(());
    }
    // reference: one unnest array query — tokio-postgres array binding needs
    // the array-impls feature, dormant path never exercised by the surface;
    // per-name to_regclass loop yields the identical result set (ledgered)
    let mut existing: Vec<String> = Vec::new();
    for (_, audit_fq) in &targets {
        let row = conn
            .query_one("SELECT to_regclass($1)::text AS oid", &[&audit_fq])
            .await
            .map_err(|e| bare_server_message(&e))?;
        let oid: Option<String> = row.get(0);
        if oid.is_some() {
            existing.push(audit_fq.clone());
        }
    }
    let mut missing: Vec<String> = Vec::new();
    for (fq, audit_fq) in &targets {
        if !existing.contains(audit_fq) {
            continue;
        }
        // does the patch itself insert into the audit table?
        let needle = audit_fq.clone();
        let hits = scan_seed_targets(&f.raw);
        let audit_present = hits.iter().any(|(s, t)| format!("{s}.{t}") == needle);
        if !audit_present {
            missing.push(fq.clone());
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "db-migration: {} seeds auditable table(s) {} without an audit trail — SQL seeds bypass the DAL so @AuditTrail never fires; add the <table>_audit INSERT rows or opt out with '-- pb:no-audit-trail'",
            f.filename,
            missing.join(", ")
        ))
    }
}

pub fn list_patch_files(directory: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".sql") {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out
}

pub async fn read_mode(
    conn: &tokio_postgres::Client,
    schema: &str,
) -> Result<Option<String>, String> {
    let fq = format!("{schema}.config_entries");
    let reg = conn
        .query_one("SELECT to_regclass($1)::text AS oid", &[&fq])
        .await
        .map_err(|e| bare_server_message(&e))?;
    let oid: Option<String> = reg.get(0);
    if oid.is_none() {
        return Ok(None);
    }
    let sql = format!(
        "SELECT value FROM \"{schema}\".config_entries WHERE key = 'db_migration.mode' LIMIT 1"
    );
    let rows = conn
        .query(&sql, &[])
        .await
        .map_err(|e| bare_server_message(&e))?;
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(rows[0].get(0)))
}

pub async fn acquire_advisory_lock(
    conn: &tokio_postgres::Client,
    schema: &str,
    wait_ms: u64,
) -> Result<bool, String> {
    let deadline = Instant::now() + std::time::Duration::from_millis(wait_ms);
    loop {
        let row = conn
            .query_one(
                "SELECT pg_try_advisory_lock(hashtext('primebrick:migrate:' || $1)) AS locked",
                &[&schema],
            )
            .await
            .map_err(|e| bare_server_message(&e))?;
        let locked: bool = row.get(0);
        if locked {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_status(
    conn: &tokio_postgres::Client,
    registry_fq: &str,
    f: &PatchFile,
    status: &str,
    signing_key: Option<&TrustedKey>,
    actor: Option<&str>,
    duration_ms: Option<i32>,
    error: Option<&str>,
    atomic: bool,
) -> Result<(), String> {
    let sql = format!(
        "INSERT INTO {registry_fq}
       (patch_name, content_sha256, status, signed_key_id, attempts,
        duration_ms, error, applied_by, atomic, applied_at, updated_at)
     VALUES ($1,$2,$3,$4,1,$5,$6,$7,$8, now(), now())
     ON CONFLICT (patch_name) DO UPDATE SET
       content_sha256 = EXCLUDED.content_sha256,
       status       = EXCLUDED.status,
       signed_key_id= EXCLUDED.signed_key_id,
       attempts     = {PATCH_REGISTRY_TABLE}.attempts + 1,
       duration_ms  = COALESCE(EXCLUDED.duration_ms, {PATCH_REGISTRY_TABLE}.duration_ms),
       error        = EXCLUDED.error,
       applied_by   = COALESCE(EXCLUDED.applied_by, {PATCH_REGISTRY_TABLE}.applied_by),
       atomic       = EXCLUDED.atomic,
       applied_at   = CASE WHEN EXCLUDED.status IN ('applied','resolved_manual')
                           THEN now() ELSE {PATCH_REGISTRY_TABLE}.applied_at END,
       updated_at   = now()"
    );
    let key_id: Option<&str> = signing_key.map(|k| k.key_id.as_str());
    conn.execute(
        &sql,
        &[
            &f.patch_name,
            &f.sha256,
            &status,
            &key_id,
            &duration_ms,
            &error,
            &actor,
            &atomic,
        ],
    )
    .await
    .map_err(|e| bare_server_message(&e))?;
    Ok(())
}

pub struct MigrationOptions<'a> {
    pub schema: &'a str,
    pub patches_dir: &'a Path,
    pub db_meta_dir: Option<&'a Path>,
    pub allowed_trust: Vec<&'a str>,
    pub approved_reviews: Vec<String>,
    pub first_boot: bool,
    pub actor: Option<&'a str>,
    pub lock_wait_ms: u64,
}

/// The apply side of the Primebrick DB migration system — faithful port.
/// `conn` is a tokio-postgres client in autocommit mode (raw tx control).
pub async fn run_migrations(
    conn: &tokio_postgres::Client,
    opts: &MigrationOptions<'_>,
) -> Result<MigrationRunResult, String> {
    let schema = opts.schema;
    let registry_fq = format!("\"{schema}\".{PATCH_REGISTRY_TABLE}");
    let mut result = MigrationRunResult::new();

    let filenames = list_patch_files(opts.patches_dir);
    let mut locked = false;

    let outcome: Result<MigrationRunResult, String> = async {
        locked = acquire_advisory_lock(conn, schema, opts.lock_wait_ms).await?;
        if !locked {
            return Err(
                "db-migration: advisory lock not acquired within wait budget — another migrator running?"
                    .to_string(),
            );
        }

        // ── first-boot guard — anti-bifurcation ─────────────────────────
        if !opts.first_boot {
            let reg = conn
                .query_one("SELECT to_regclass($1)::text AS oid", &[&registry_fq])
                .await
                .map_err(|e| bare_server_message(&e))?;
            let oid: Option<String> = reg.get(0);
            if oid.is_some() {
                let c = conn
                    .query_one(&format!("SELECT count(*)::int AS n FROM {registry_fq}"), &[])
                    .await
                    .map_err(|e| bare_server_message(&e))?;
                let n: i32 = c.get(0);
                if n == 0 {
                    return Err(format!(
                        "db-migration: {registry_fq} exists but is empty — incomplete materialization; pass firstBoot: true to proceed"
                    ));
                }
            } else {
                return Err(format!(
                    "db-migration: {registry_fq} does not exist — schema \"{schema}\" was never materialized. Running migrations here would create a parallel empty installation (schema bifurcation). If this is a genuine first boot, pass firstBoot: true"
                ));
            }
        }

        // ── registry self-bootstrap ──────────────────────────────────────
        conn.batch_execute(&patch_registry_ddl(schema))
            .await
            .map_err(|e| bare_server_message(&e))?;

        // ── mode (config_entries — DB, not env) ──────────────────────────
        let raw_mode = read_mode(conn, schema).await?;
        let mode = match raw_mode.as_deref() {
            Some("check") => "check",
            Some("off") => "off",
            _ => "apply",
        };
        result.mode = mode.to_string();

        if filenames.is_empty() {
            return Ok(result);
        }
        if mode == "off" {
            return Ok(result);
        }

        // ── manifest provenance gate ─────────────────────────────────────
        let meta_dir = opts
            .db_meta_dir
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| {
                opts.patches_dir
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_default()
            });
        let manifest_path = meta_dir.join(MANIFEST_FILENAME);
        let keys_path = meta_dir.join("keys.json");
        let manifest = load_manifest(&manifest_path);
        let Some(manifest) = manifest else {
            result.security_events.push("manifest_missing".to_string());
            return Err(format!(
                "db-migration: {} patch file(s) present but no MANIFEST.json at {} — refusing (fail-closed)",
                filenames.len(),
                manifest_path.display()
            ));
        };
        let keyring = load_keyring(&keys_path).map_err(|e| e.message)?;
        let signing_key = verify_manifest(&manifest, &keyring, &opts.allowed_trust)
            .map_err(|e| e.message)?;

        let mut files: Vec<PatchFile> = Vec::new();
        for filename in &filenames {
            let raw = std::fs::read_to_string(opts.patches_dir.join(filename))
                .map_err(|e| e.to_string())?;
            let patch_name = patch_name_from_filename(filename);
            let sha = sha256_hex(&normalize_patch_eol(&raw));
            let sha_raw = sha256_hex(&raw);
            let declared = match &manifest {
                primebrick_core::Value::Object(entries) => entries
                    .iter()
                    .find(|(n, _)| *n == "patches")
                    .and_then(|(_, p)| match p {
                        primebrick_core::Value::Object(pe) => pe
                            .iter()
                            .find(|(n, _)| *n == patch_name)
                            .and_then(|(_, v)| match v {
                                primebrick_core::Value::Str(s) => Some(s.clone()),
                                _ => None,
                            }),
                        _ => None,
                    }),
                _ => None,
            };
            let Some(declared) = declared else {
                result
                    .security_events
                    .push(format!("patch_unknown:{patch_name}"));
                return Err(format!(
                    "db-migration: {filename} is not in MANIFEST.json — refusing (fail-closed)"
                ));
            };
            if declared != sha {
                result
                    .security_events
                    .push(format!("patch_sha_mismatch:{patch_name}"));
                return Err(format!(
                    "db-migration: {filename} content sha256 ≠ manifest — refusing (fail-closed)"
                ));
            }
            let (requires_review, no_transaction, no_audit_trail) = parse_patch_pragmas(&raw);
            files.push(PatchFile {
                filename: filename.clone(),
                patch_name,
                raw,
                sha256: sha,
                sha256_raw: sha_raw,
                requires_review,
                no_transaction,
                no_audit_trail,
            });
        }

        // ── registry prefetch (ONE query, in-memory map) ─────────────────
        let rows = conn
            .query(
                &format!(
                    "SELECT patch_name, content_sha256, status, signed_key_id, attempts,
              duration_ms, error, applied_by, resolved_by, resolved_note, atomic,
              applied_at, updated_at
         FROM {registry_fq}"
                ),
                &[],
            )
            .await
            .map_err(|e| bare_server_message(&e))?;
        let mut by_name: std::collections::HashMap<String, (String, String)> =
            std::collections::HashMap::new();
        for row in &rows {
            let name: String = row.get(0);
            let sha: String = row.get(1);
            let status: String = row.get(2);
            by_name.insert(name, (sha, status));
        }

        // immutability: an applied patch whose content changed → refuse everything
        for f in &files {
            if let Some((reg_sha, reg_status)) = by_name.get(&f.patch_name)
                && (reg_status == "applied" || reg_status == "resolved_manual")
                && reg_sha != &f.sha256
                && reg_sha != &f.sha256_raw
            {
                return Err(format!(
                    "db-migration: {} is registered as {reg_status} with a different sha256 — immutable patch changed, refusing",
                    f.filename
                ));
            }
        }

        if mode == "check" {
            return Ok(result);
        }

        conn.execute("SET lock_timeout = '10s'", &[])
            .await
            .map_err(|e| bare_server_message(&e))?;
        conn.execute("SET idle_in_transaction_session_timeout = '60s'", &[])
            .await
            .map_err(|e| bare_server_message(&e))?;

        for f in &files {
            let reg = by_name.get(&f.patch_name);
            if let Some((_, st)) = reg
                && (st == "applied" || st == "resolved_manual")
            {
                result.skipped.push(f.patch_name.clone());
                continue;
            }
            let review_ok = reg.is_some_and(|(_, st)| st == "approved")
                || opts.approved_reviews.iter().any(|r| r == &f.patch_name);
            if f.requires_review && !review_ok {
                upsert_status(
                    conn,
                    &registry_fq,
                    f,
                    "pending_review",
                    Some(&signing_key),
                    opts.actor,
                    None,
                    None,
                    !f.no_transaction,
                )
                .await?;
                result.pending_review.push(f.patch_name.clone());
                result.degraded = true;
                break;
            }

            let started_at = Instant::now();
            let attempt: Result<(), String> = async {
                assert_translation_key_grammar(f)?;
                if !f.no_audit_trail {
                    assert_seed_audit_trail(conn, f).await?;
                }
                let segments = parse_patch_segments(&f.raw);
                let atomic =
                    segments.len() == 1 && segments[0].kind == SegmentKind::Tx;
                if atomic {
                    conn.execute("BEGIN", &[]).await.map_err(|e| bare_server_message(&e))?;
                    let inner: Result<(), String> = async {
                        conn.execute("SET LOCAL statement_timeout = '5min'", &[])
                            .await
                            .map_err(|e| bare_server_message(&e))?;
                        conn.batch_execute(&strip_tx_control(&segments[0].sql))
                            .await
                            .map_err(|e| bare_server_message(&e))?;
                        upsert_status(
                            conn,
                            &registry_fq,
                            f,
                            "applied",
                            Some(&signing_key),
                            opts.actor,
                            Some(started_at.elapsed().as_millis() as i32),
                            None,
                            true,
                        )
                        .await?;
                        conn.execute("COMMIT", &[]).await.map_err(|e| bare_server_message(&e))?;
                        Ok(())
                    }
                    .await;
                    if inner.is_err() {
                        let _ = conn.execute("ROLLBACK", &[]).await;
                    }
                    inner?;
                } else {
                    for seg in &segments {
                        if seg.kind == SegmentKind::Tx {
                            conn.execute("BEGIN", &[]).await.map_err(|e| bare_server_message(&e))?;
                            let inner: Result<(), String> = async {
                                conn.execute("SET LOCAL statement_timeout = '5min'", &[])
                                    .await
                                    .map_err(|e| bare_server_message(&e))?;
                                conn.batch_execute(&strip_tx_control(&seg.sql))
                                    .await
                                    .map_err(|e| bare_server_message(&e))?;
                                conn.execute("COMMIT", &[]).await.map_err(|e| bare_server_message(&e))?;
                                Ok(())
                            }
                            .await;
                            if inner.is_err() {
                                let _ = conn.execute("ROLLBACK", &[]).await;
                            }
                            inner?;
                        } else {
                            for stmt in split_sql_statements(&seg.sql) {
                                if is_tx_control_statement(&stmt) {
                                    continue;
                                }
                                conn.batch_execute(&stmt)
                                    .await
                                    .map_err(|e| bare_server_message(&e))?;
                            }
                        }
                    }
                    conn.execute("BEGIN", &[]).await.map_err(|e| bare_server_message(&e))?;
                    let inner: Result<(), String> = async {
                        upsert_status(
                            conn,
                            &registry_fq,
                            f,
                            "applied",
                            Some(&signing_key),
                            opts.actor,
                            Some(started_at.elapsed().as_millis() as i32),
                            None,
                            false,
                        )
                        .await?;
                        conn.execute("COMMIT", &[]).await.map_err(|e| bare_server_message(&e))?;
                        Ok(())
                    }
                    .await;
                    if inner.is_err() {
                        let _ = conn.execute("ROLLBACK", &[]).await;
                    }
                    inner?;
                }
                Ok(())
            }
            .await;

            match attempt {
                Ok(()) => {
                    result.applied.push(f.patch_name.clone());
                }
                Err(message) => {
                    // failure marker in its OWN transaction — survives the patch rollback
                    let _ = upsert_status(
                        conn,
                        &registry_fq,
                        f,
                        "failed",
                        Some(&signing_key),
                        opts.actor,
                        None,
                        Some(&message),
                        !f.no_transaction,
                    )
                    .await;
                    result.failed.push((f.patch_name.clone(), message));
                    result.degraded = true;
                    break;
                }
            }
        }

        // ── pre-patch read reload invariant: re-read mode ────────────────
        result.next_mode = read_mode(conn, schema).await.ok().flatten();

        Ok(result)
    }
    .await;

    if locked {
        let _ = conn
            .execute(
                "SELECT pg_advisory_unlock(hashtext('primebrick:migrate:' || $1))",
                &[&schema],
            )
            .await;
    }

    outcome
}
