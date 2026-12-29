//! ram_index.rs — the RAM query index, rust mirror of dal-v3/src/query/ram-index.ts
//! through the python port (W-FLE.5). The piece-6 query plane for secured columns.
//!
//! Contract (Piece 6 RATIFIED, mai riaprire — the mirror changes nothing):
//!  - plaintext SOLO in RAM volatile del processo owner — same trust domain as
//!    the keys: nothing persists anywhere, zero derived leakage
//!  - structure = entries array + exact-match Map + native scan operations
//!    (linear scan — no trie/n-gram/secondary indexes)
//!  - COMPLETEZZA OBBLIGATORIA: the per-column index must be complete or
//!    queries lie — partial eviction impossible by construction
//!  - lazy warm at first touch; the reference chunking anti-event-loop is
//!    absorbed by construction: the rust warm runs inside the tokio task
//!    exactly like every other dal operation (impedance adaptation ledgered)
//!  - the display NEVER passes through the index — it decrypts fresh
//!    ciphertext (piece 5)
//!
//! Operator semantics mirror SQL faithfully — `=` is byte-exact, LIKE/ILIKE
//! carry `%`/`_` pattern semantics, NULLs never match value predicates
//! (SQL tri-state).
//!
//! JS-impedance ledger (byte-exact by construction):
//!  - `typeof x === "number"` in the reference covers NON-INTEGER numbers only
//!    in every production path: ext-json materializes integers as bigint on
//!    parse, so integer scalars are bigint-typed — EXCLUDED from the
//!    exact-match plane (ram-index.ts:183). The rust closed Value model carries
//!    the same split by construction: Number(f64) IS the JS number analog,
//!    BigInt IS the bigint analog. Exact-plane membership therefore reads:
//!    Str/Number/Bool indexable, BigInt NEVER — reproducing the reference for
//!    every value that round-trips through ext-json, which is every production
//!    value (frozen in golden case filter/numeric-equality: equality on an int4
//!    hot column matches nothing, ever).
//!  - js_str conversions mirror JS String(): bool → "true"/"false", integral
//!    float without the trailing ".0" (String(9.0) === "9" in JS).
//!
//! Concurrency design (rust impedance, ledgered — never a semantic deviation):
//!  - the memory state lives behind std::sync::Mutex with SHORT critical
//!    sections — reads/upserts/drops never hold it across an await;
//!  - warm serialization rides a per-column tokio::sync::Mutex because the
//!    scan awaits I/O inside the critical section — std::Mutex across await
//!    is poison, and the python threading.Lock semantics (the second waiter
//!    finds the column ready and returns) reproduce exactly through the
//!    double-check after acquisition;
//!  - evaluate/sort/scan are async in rust where python is sync — psycopg is
//!    synchronous by nature, tokio-postgres never: the lazy-warm-at-first-
//!    touch contract is unchanged, only the calling convention adapts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use primebrick_core::Value;

use crate::field_read_path::{deserialize_secured_scalars_in_place, open_rows_secured_in_place};
use crate::field_write_path::FieldKeyCustody;

const NUMERIC_TYPES: [&str; 7] = [
    "float8", "float4", "int2", "int4", "int8", "numeric", "decimal",
];

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// JS String() mirror for the scalar domain the index handles.
/// Null → "null" is unreachable in practice (nulls never enter the exact
/// plane and the tri-state skips them in scans) but mirrored for totality.
pub fn js_str(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(f) => {
            if f.fract() == 0.0 && f.abs() < 1e21 {
                format!("{}", *f as i64)
            } else {
                format!("{f}")
            }
        }
        Value::BigInt(b) => b.to_string(),
        Value::Str(s) => s.clone(),
        Value::Decimal(d) => d.to_string(),
        Value::Instant(i) => primebrick_core::instant_iso_millis(i),
        other => format!("{other:?}"),
    }
}

/// The ram-index.ts:183 membership test mirrored through the codec impedance
/// doctrine: JS string|number|boolean ↔ rust Str|Number|Bool — BigInt is the
/// bigint analog and NEVER enters the exact-match plane; Decimal/Instant are
/// object-typed in the reference, never indexable either.
pub fn exact_plane_indexable(value: &Value) -> bool {
    matches!(value, Value::Str(_) | Value::Number(_) | Value::Bool(_))
}

/// SQL LIKE-pattern → regex: `%` any-run, `_` single-char, everything else
/// literal — backslash escapes the wildcards (the reference conversion,
/// ram-index.ts:56 — NOTE the escape char here is the backslash of the RAM
/// plane, never the `#` of the SQL ESCAPE clause; the needle arrives
/// SQL-escaped and the planes interpret it each in their own grammar,
/// exactly like the reference does).
fn like_pattern_to_regex(pattern: &str, case_insensitive: bool) -> regex::Regex {
    let mut out = String::from("^");
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            out.push_str(&regex::escape(&chars[i + 1].to_string()));
            i += 2;
            continue;
        }
        if ch == '%' {
            out.push_str("[\\s\\S]*");
        } else if ch == '_' {
            out.push_str("[\\s\\S]");
        } else {
            out.push_str(&regex::escape(&ch.to_string()));
        }
        i += 1;
    }
    out.push('$');
    let mut builder = regex::RegexBuilder::new(&out);
    builder.case_insensitive(case_insensitive);
    // the pattern space is constrained by construction — operator-generated
    // regexes compile; a failure here is a port bug, never user input reaching
    // an arbitrary regex shape (every char is escaped except the wildcards).
    builder
        .build()
        .unwrap_or_else(|_| regex::Regex::new("^$").expect("empty regex compiles"))
}

/// Column descriptor the index is constructed over.
#[derive(Clone)]
pub struct RamColumn {
    pub property_key: String,
    pub sql_name: String,
    /// normalized base type — process-lifetime by construction: the registry
    /// is immortal by design, so ensure() leaks the few normalized bytes once
    /// per hot column; the deserializer closure contract (`Option<&str>`
    /// higher-ranked) is statically satisfiable only this way.
    pub pg_type: Option<&'static str>,
}

struct ColumnState {
    ready: bool,
    /// writes racing an in-flight warm — applied at warm completion so the
    /// completeness invariant holds in every ordering.
    warming: bool,
    pending_writes: Vec<(String, Value)>,
    /// insertion-ordered entries — the scan/sort source of truth
    entries: Vec<(String, Value)>,
    /// exact-match plane: serialized-value → [uuids] (byte-exact semantics)
    exact: HashMap<String, Vec<String>>,
    by_uuid: HashMap<String, usize_entry::ByUuidEntry>,
    /// version stamps (piece 6.9) — out-of-order stale updates discard
    version_by_uuid: HashMap<String, i64>,
}

// the by_uuid map carries the entry VALUE directly — positional indexing into
// entries would rot on every removal; removal filters entries by uuid scan
// exactly like the reference (arrays are page-sized, linear by design).
mod usize_entry {
    pub type ByUuidEntry = primebrick_core::Value;
}

impl ColumnState {
    fn new() -> Self {
        ColumnState {
            ready: false,
            warming: false,
            pending_writes: Vec::new(),
            entries: Vec::new(),
            exact: HashMap::new(),
            by_uuid: HashMap::new(),
            version_by_uuid: HashMap::new(),
        }
    }
}

struct ColumnCell {
    state: Mutex<ColumnState>,
    warm_lock: tokio::sync::Mutex<()>,
}

/// The ports the index consumes — custody only. tokio-postgres 0.7.19 Client
/// is NOT Clone and the registry is process-global 'static: the connection
/// therefore rides every evaluate/sort call as a parameter — semantically
/// identical to the python closure capture (it is always the service's own
/// long-lived connection), ownership honest by construction.
#[derive(Clone)]
pub struct RamPorts {
    pub custody: Arc<dyn FieldKeyCustody>,
}

pub struct RamQueryIndex {
    schema: String,
    table_name: String,
    columns: Vec<RamColumn>,
    ports: RamPorts,
    cells: HashMap<String, Arc<ColumnCell>>,
}

fn upsert_entry(state: &mut ColumnState, uuid: &str, value: Value, version: Option<i64>) {
    if let Some(v) = version {
        if let Some(have) = state.version_by_uuid.get(uuid)
            && v < *have
        {
            return; // stale out-of-order update — discard by construction
        }
        state.version_by_uuid.insert(uuid.to_string(), v);
    }
    if let Some(existing) = state.by_uuid.remove(uuid) {
        state.entries.retain(|(u, _)| u != uuid);
        if exact_plane_indexable(&existing) {
            let key = js_str(&existing);
            if let Some(lst) = state.exact.get_mut(&key) {
                lst.retain(|u| u != uuid);
                if lst.is_empty() {
                    state.exact.remove(&key);
                }
            }
        }
    }
    state.by_uuid.insert(uuid.to_string(), value.clone());
    state.entries.push((uuid.to_string(), value.clone()));
    if exact_plane_indexable(&value) {
        let key = js_str(&value);
        state.exact.entry(key).or_default().push(uuid.to_string());
    }
}

fn drop_entry(state: &mut ColumnState, uuid: &str) {
    if let Some(existing) = state.by_uuid.remove(uuid) {
        state.version_by_uuid.remove(uuid);
        state.entries.retain(|(u, _)| u != uuid);
        if exact_plane_indexable(&existing) {
            let key = js_str(&existing);
            if let Some(lst) = state.exact.get_mut(&key) {
                lst.retain(|u| u != uuid);
                if lst.is_empty() {
                    state.exact.remove(&key);
                }
            }
        }
    }
}

impl RamQueryIndex {
    pub fn new(schema: &str, table_name: &str, columns: Vec<RamColumn>, ports: RamPorts) -> Self {
        let cells = columns
            .iter()
            .map(|c| {
                (
                    c.property_key.clone(),
                    Arc::new(ColumnCell {
                        state: Mutex::new(ColumnState::new()),
                        warm_lock: tokio::sync::Mutex::new(()),
                    }),
                )
            })
            .collect();
        RamQueryIndex {
            schema: schema.to_string(),
            table_name: table_name.to_string(),
            columns,
            ports,
            cells,
        }
    }

    pub fn has_column(&self, property_key: &str) -> bool {
        self.cells.contains_key(property_key)
    }

    pub fn column_keys(&self) -> Vec<String> {
        self.columns
            .iter()
            .map(|c| c.property_key.clone())
            .collect()
    }

    pub fn known_uuids(&self, property_key: &str) -> Vec<String> {
        let Some(cell) = self.cells.get(property_key) else {
            return Vec::new();
        };
        let state = cell.state.lock().expect("ram index mutex poisoned");
        if !state.ready {
            return Vec::new();
        }
        state.by_uuid.keys().cloned().collect()
    }

    // ── warm — the lazy scan (piece 6.7) ────────────────────────────────────

    async fn warm_column(
        &self,
        client: &tokio_postgres::Client,
        property_key: &str,
    ) -> Result<(), crate::executor::DalError> {
        let cell = self
            .cells
            .get(property_key)
            .ok_or_else(|| crate::executor::DalError {
                detail: None,
                js_name: None,
                code: None,
                message: format!(
                    "RAM index: column {property_key} is not indexed on {}.{}",
                    self.schema, self.table_name
                ),
            })?;
        // fast path — short lock, no I/O
        {
            let state = cell.state.lock().expect("ram index mutex poisoned");
            if state.ready {
                return Ok(());
            }
        }
        // warm serialization — the second waiter re-checks after acquisition
        // and finds the column ready: the reference promise-sharing mirrored.
        let _warm_guard = cell.warm_lock.lock().await;
        let needs_warm = {
            let mut state = cell.state.lock().expect("ram index mutex poisoned");
            if state.ready {
                false
            } else {
                state.warming = true;
                state.pending_writes = Vec::new();
                true
            }
        };
        if !needs_warm {
            return Ok(());
        }
        let warm_result = self.scan_and_fill(client, property_key, cell).await;
        // completion — whatever the scan outcome, the warming flag releases
        // and pending writes either merge (success) or stay queued for the
        // next attempt (failure — the invariant holds: nothing ready, nothing
        // half-filled; the error propagates to the caller).
        {
            let mut state = cell.state.lock().expect("ram index mutex poisoned");
            state.warming = false;
            if warm_result.is_ok() {
                state.ready = true;
                let pending = std::mem::take(&mut state.pending_writes);
                for (uuid, value) in pending {
                    upsert_entry(&mut state, &uuid, value, None);
                }
            }
        }
        warm_result
    }

    async fn scan_and_fill(
        &self,
        client: &tokio_postgres::Client,
        property_key: &str,
        cell: &Arc<ColumnCell>,
    ) -> Result<(), crate::executor::DalError> {
        let col = self
            .columns
            .iter()
            .find(|c| c.property_key == property_key)
            .expect("cell existence implies column existence");
        let sql = format!(
            "SELECT {} AS entity_uuid, {} AS value FROM {}.{}",
            quote_ident("entity_uuid"),
            quote_ident(&col.sql_name),
            quote_ident(&self.schema),
            quote_ident(&format!("{}_pii", self.table_name)),
        );
        let rows = client
            .query(&sql, &[])
            .await
            .map_err(|e| crate::executor::DalError {
                detail: None,
                js_name: None,
                code: None,
                message: format!("RAM index warm scan failed for {property_key}: {e}"),
            })?;
        // uuid impedance: the driver materializes uuid columns as Uuid objects
        // — the index keys canonicalize to the lowercase string form so
        // write-through subjects (always strings) and scan uuids share the
        // keyspace.
        let mut scan_rows: Vec<primebrick_core::OrderedObject> = Vec::new();
        for row in &rows {
            let decoded =
                crate::executor::decode_row(row).map_err(|e| crate::executor::DalError {
                    detail: None,
                    js_name: None,
                    code: None,
                    message: format!("RAM index warm decode failed: {e}"),
                })?;
            let entity_uuid = decoded
                .get("entity_uuid")
                .map(|v| match v {
                    Value::Str(s) => s.clone(),
                    other => js_str(other),
                })
                .unwrap_or_default();
            let value = decoded.get("value").cloned().unwrap_or(Value::Null);
            let mut obj = primebrick_core::OrderedObject::new();
            obj.insert("uuid", Value::string(entity_uuid));
            obj.insert(property_key, value);
            scan_rows.push(obj);
        }
        let keys = vec![property_key.to_string()];
        open_rows_secured_in_place(
            &self.schema,
            &mut scan_rows,
            &keys,
            Some(self.ports.custody.as_ref()),
            client,
        )
        .await?;
        deserialize_secured_scalars_in_place(&mut scan_rows, &keys, &|_k| col.pg_type);
        // materialize — one short critical section; shredded rows (key
        // destroyed — the decrypt seam absorbs them into absence) never
        // index: their plaintext no longer exists.
        let mut state = cell.state.lock().expect("ram index mutex poisoned");
        for row in &scan_rows {
            if row.get(property_key).is_none() {
                continue;
            }
            let uuid = row
                .get("uuid")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let value = row.get(property_key).cloned().unwrap_or(Value::Null);
            upsert_entry(&mut state, &uuid, value, None);
        }
        Ok(())
    }

    // ── write-through (piece 6.9) ───────────────────────────────────────────

    /// The write path feeds the plaintext it just sealed — zero extra decrypt,
    /// same operation, never a stale read of this instance's own writes.
    /// Cold indexes skip: the lazy warm scans fresh state anyway.
    pub fn update_row(&self, uuid: &str, values: &[(String, Value)], version: Option<i64>) {
        for (key, value) in values {
            let Some(cell) = self.cells.get(key) else {
                continue;
            };
            let mut state = cell.state.lock().expect("ram index mutex poisoned");
            if state.warming {
                state.pending_writes.push((uuid.to_string(), value.clone()));
                continue;
            }
            if !state.ready {
                continue; // cold index warms lazily — entries materialize at first touch
            }
            upsert_entry(&mut state, uuid, value.clone(), version);
        }
    }

    pub fn drop_row(&self, uuid: &str) {
        for cell in self.cells.values() {
            let mut state = cell.state.lock().expect("ram index mutex poisoned");
            if !state.ready {
                continue;
            }
            drop_entry(&mut state, uuid);
        }
    }

    // ── the query plane ─────────────────────────────────────────────────────

    /// Evaluate one predicate against one column — SQL semantics faithfully:
    /// NULL never matches a value predicate (tri-state), `=` byte-exact,
    /// LIKE/ILIKE full pattern semantics, comparisons type-aware.
    /// Returns the matching uuid set.
    pub async fn evaluate(
        &self,
        client: &tokio_postgres::Client,
        property_key: &str,
        op: &str,
        value: &Value,
    ) -> Result<Vec<String>, crate::executor::DalError> {
        self.warm_column(client, property_key).await?;
        let cell = self.cells.get(property_key).expect("warm implies cell");
        let col = self
            .columns
            .iter()
            .find(|c| c.property_key == property_key)
            .expect("cell implies column");
        let numeric = col
            .pg_type
            .map(|t| NUMERIC_TYPES.contains(&t.to_lowercase().as_str()))
            .unwrap_or(false);
        let upper = op.to_uppercase();
        let state = cell.state.lock().expect("ram index mutex poisoned");
        let mut out: Vec<String> = Vec::new();

        if upper == "=" && !matches!(value, Value::Null | Value::Array(_) | Value::Object(_)) {
            // typeof value !== "object" in the reference — JS null IS object-typed,
            // so `= null` never takes the fast path (the mirrored edge, never
            // exercised in the frozen cases but byte-exact by construction).
            let key = js_str(value);
            if let Some(uuids) = state.exact.get(&key) {
                out.extend(uuids.iter().cloned());
            }
            return Ok(out);
        }

        if upper == "IN" || upper == "NOT IN" {
            let list: Vec<String> = match value {
                Value::Array(items) => items.iter().map(js_str).collect(),
                other => vec![js_str(other)],
            };
            for (uuid, entry_value) in &state.entries {
                if matches!(entry_value, Value::Null) {
                    continue; // tri-state — NULL matches neither IN nor NOT IN
                }
                let hit = list.iter().any(|n| *n == js_str(entry_value));
                if (upper == "IN" && hit) || (upper == "NOT IN" && !hit) {
                    out.push(uuid.clone());
                }
            }
            return Ok(out);
        }

        if upper == "IS" || upper == "IS NOT" {
            let want_null = matches!(value, Value::Null) || js_str(value).to_uppercase() == "NULL";
            for (uuid, entry_value) in &state.entries {
                let is_null = matches!(entry_value, Value::Null);
                let verdict = if want_null { is_null } else { !is_null };
                if (upper == "IS" && verdict) || (upper == "IS NOT" && !verdict) {
                    out.push(uuid.clone());
                }
            }
            return Ok(out);
        }

        let matches_cell = |cell_value: &Value| -> bool {
            if matches!(cell_value, Value::Null) {
                return false; // SQL tri-state — NULL never matches
            }
            match upper.as_str() {
                "ILIKE" => like_pattern_to_regex(&js_str(value), true)
                    .find(&js_str(cell_value))
                    .is_some(),
                "LIKE" => like_pattern_to_regex(&js_str(value), false)
                    .find(&js_str(cell_value))
                    .is_some(),
                "=" => js_str(cell_value) == js_str(value),
                "!=" | "<>" => js_str(cell_value) != js_str(value),
                "<" | "<=" | ">" | ">=" => {
                    if numeric {
                        let a = value_as_f64(cell_value);
                        let b = value_as_f64(value);
                        match (a, b) {
                            (Some(a), Some(b)) => match upper.as_str() {
                                "<" => a < b,
                                "<=" => a <= b,
                                ">" => a > b,
                                _ => a >= b,
                            },
                            _ => false,
                        }
                    } else {
                        let a = js_str(cell_value);
                        let b = js_str(value);
                        match upper.as_str() {
                            "<" => a < b,
                            "<=" => a <= b,
                            ">" => a > b,
                            _ => a >= b,
                        }
                    }
                }
                _ => false,
            }
        };

        for (uuid, entry_value) in &state.entries {
            if matches_cell(entry_value) {
                out.push(uuid.clone());
            }
        }
        Ok(out)
    }

    /// Sort ordering for secured sort keys — PG null semantics: NULLS LAST
    /// for ASC, NULLS FIRST for DESC. rust sort_by is stable like the ES2019+
    /// Array.prototype.sort, so ties break by insertion order identically.
    pub async fn sort_uuids(
        &self,
        client: &tokio_postgres::Client,
        property_key: &str,
        direction: &str,
        candidates: Option<&std::collections::HashSet<String>>,
    ) -> Result<Vec<String>, crate::executor::DalError> {
        self.warm_column(client, property_key).await?;
        let cell = self.cells.get(property_key).expect("warm implies cell");
        let col = self
            .columns
            .iter()
            .find(|c| c.property_key == property_key)
            .expect("cell implies column");
        let numeric = col
            .pg_type
            .map(|t| NUMERIC_TYPES.contains(&t.to_lowercase().as_str()))
            .unwrap_or(false);
        let asc = direction.to_uppercase() == "ASC";
        let state = cell.state.lock().expect("ram index mutex poisoned");
        let mut rows: Vec<(String, Value)> = state
            .entries
            .iter()
            .filter(|(u, _)| candidates.map(|c| c.contains(u)).unwrap_or(true))
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            use std::cmp::Ordering;
            let av = &a.1;
            let bv = &b.1;
            let a_null = matches!(av, Value::Null);
            let b_null = matches!(bv, Value::Null);
            // null placement is direction-aware and FINAL — the desc reversal
            // below applies to the VALUE comparison only, exactly like the
            // reference's early returns (ram-index.ts comparator).
            if a_null && b_null {
                return Ordering::Equal;
            }
            if a_null {
                return if asc {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            if b_null {
                return if asc {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            let cmp = if numeric {
                match (value_as_f64(av), value_as_f64(bv)) {
                    (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
                    _ => Ordering::Equal,
                }
            } else {
                js_str(av).cmp(&js_str(bv))
            };
            if asc { cmp } else { cmp.reverse() }
        });
        Ok(rows.into_iter().map(|(u, _)| u).collect())
    }

    /// Fragment-scan helper for the search plane — substring semantics on the
    /// lowercased form (ILIKE contains), one pass per column.
    #[allow(dead_code)]
    pub async fn scan_fragment(
        &self,
        client: &tokio_postgres::Client,
        property_key: &str,
        needle_lowered: &str,
    ) -> Result<Vec<String>, crate::executor::DalError> {
        self.warm_column(client, property_key).await?;
        let cell = self.cells.get(property_key).expect("warm implies cell");
        let state = cell.state.lock().expect("ram index mutex poisoned");
        let mut out = Vec::new();
        for (uuid, entry_value) in &state.entries {
            if matches!(entry_value, Value::Null) {
                continue;
            }
            if js_str(entry_value).to_lowercase().contains(needle_lowered) {
                out.push(uuid.clone());
            }
        }
        Ok(out)
    }
}

fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(f) => Some(*f),
        Value::BigInt(b) => b.to_string().parse::<f64>().ok(),
        Value::Decimal(d) => d.to_string().trim_end_matches('d').parse::<f64>().ok(),
        Value::Str(s) => s.parse::<f64>().ok(),
        _ => None,
    }
}

// ── process-local registry + write-through ──────────────────────────────
// One index instance per (schema, table) per process — the entity-service
// consults it for query planning, the write paths feed it the plaintext they
// just sealed (piece 6.9). Completeness invariant by construction: writes
// landing BEFORE the first warm are captured by the warm scan itself; writes
// landing AFTER need the write-through.

fn registry() -> &'static Mutex<HashMap<String, Arc<RamQueryIndex>>> {
    static REG: OnceLock<Mutex<HashMap<String, Arc<RamQueryIndex>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn entity_aliases() -> &'static Mutex<HashMap<String, (String, String)>> {
    static ALIAS: OnceLock<Mutex<HashMap<String, (String, String)>>> = OnceLock::new();
    ALIAS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn registry_key(schema: &str, table_name: &str) -> String {
    format!("{schema}{table_name}")
}

pub fn ram_index_for(schema: &str, table_name: &str) -> Option<Arc<RamQueryIndex>> {
    registry()
        .lock()
        .expect("registry mutex poisoned")
        .get(&registry_key(schema, table_name))
        .cloned()
}

/// Shared idempotent ensure — the ONE construction path. Whoever touches
/// first constructs, everyone else reuses.
pub fn ram_index_ensure(
    schema: &str,
    table_name: &str,
    columns: Vec<RamColumn>,
    ports: RamPorts,
    entity_api_name: Option<&str>,
) -> Arc<RamQueryIndex> {
    let key = registry_key(schema, table_name);
    let mut reg = registry().lock().expect("registry mutex poisoned");
    if let Some(existing) = reg.get(&key) {
        return existing.clone();
    }
    let index = Arc::new(RamQueryIndex::new(schema, table_name, columns, ports));
    reg.insert(key, index.clone());
    if let Some(name) = entity_api_name {
        entity_aliases()
            .lock()
            .expect("alias mutex poisoned")
            .insert(
                name.to_string(),
                (schema.to_string(), table_name.to_string()),
            );
    }
    index
}

/// Write-through hook — called by the write paths with the plaintext values
/// they just sealed, inside the same operation. Safe direction by
/// construction: a phantom entry never surfaces as data because final rows
/// always come through SQL composition; a missing entry would make queries
/// lie — so the update is eager.
pub fn ram_index_write_through(
    schema: &str,
    table_name: &str,
    subject: &str,
    plaintext_values: &[(String, Value)],
    version: Option<i64>,
) {
    if let Some(index) = ram_index_for(schema, table_name) {
        index.update_row(subject, plaintext_values, version);
    }
}

/// Drop hook — row removal (hard delete / future oblio paths).
pub fn ram_index_drop_row(schema: &str, table_name: &str, subject: &str) {
    if let Some(index) = ram_index_for(schema, table_name) {
        index.drop_row(subject);
    }
}
