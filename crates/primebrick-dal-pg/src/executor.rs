//! executor — the write-path execution engine of the Rust DAL.
//!
//! Faithful port of the reference write execution (transcribed from the
//! byte-proven python port `primebrick-dal-py/src/primebrick_dal/executor.py`,
//! write side): single-row add/update/delete/restore through tokio-postgres
//! on real PostgreSQL, with audit stamping, optimistic version guards,
//! unique conflict enforcement, delta computation and audit-trail writes.
//!
//! Design invariants (verbatim):
//! - clock values are server-side (`clock_timestamp()` inline), never client;
//! - PG error text propagates bare (`DbError::message()`), never decorated;
//! - typed client errors carry the exact reference vocabulary and codes;
//! - the returned projection drops the surrogate `id` and follows declaration
//!   order — key order is contract.
//!
//! Placeholder doctrine: the generators emit PG-native `$n` and tokio-postgres
//! speaks `$n` natively — the psycopg `%s` translation seam of the python
//! port simply has no existence here.

use std::collections::BTreeMap;

use primebrick_core::Value;
use tokio_postgres::types::{ToSql, Type};

use crate::meta::EntityMeta;

pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

// ─── typed client errors — exact reference vocabulary ───────────────────────

#[derive(Debug)]
pub struct DalError {
    pub js_name: Option<&'static str>,
    pub code: Option<&'static str>,
    pub message: String,
    /// The PG wire DETAIL payload (pg_raise jsonb string) — lossless carrier.
    /// The boundary mapper parses it once; middle layers never inspect it.
    pub detail: Option<String>,
}

impl std::fmt::Display for DalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for DalError {}

pub fn validation_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("ValidationError"),
        code: Some("VALIDATION"),
        message,
    }
}

pub fn missing_version_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("MissingVersionError"),
        code: Some("ERR02"),
        message,
    }
}

pub fn record_vanished_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("RecordVanishedError"),
        code: Some("ERR03"),
        message,
    }
}

pub fn not_found_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("NotFoundError"),
        code: Some("NOT_FOUND"),
        message,
    }
}

// ─── entity meta model (executor-facing, declaration-order preserving) ─────

#[derive(Debug, Clone)]
pub struct WriteColumn {
    pub name: String,
    pub pg_type: String,
    pub role: Option<&'static str>,
    pub unique: bool,
    pub key: bool,
    /// writeMode fact from authoring (`once` freeze / `only` never-read) —
    /// enforcement lives in this executor, the fact only travels here.
    pub write_mode: Option<&'static str>,
    /// `@SequenceField` binding — the derived identity `<table>.<sqlname>`
    /// plus the deterministic catalog uuid, known before the row exists
    /// (entity-decorators.ts:1744-1746 mirror). Resolution lives in
    /// sequence_runtime; the fact only travels here.
    pub seq_bound: Option<crate::sequence_runtime::SeqBound>,
    /// varchar capacity — the rendered sequence value never exceeds the
    /// column length (typed refusal at claim time, never a PG truncation).
    pub length: Option<u32>,
    /// `@FieldSecured` — FLE born-secured (W-FLE.3 mirror): the column
    /// lives ONLY in the sibling ext table, never in the base row; the
    /// write funnel partitions it out before any SQL.
    pub field_secured: bool,
}

// seq-bound identity facts are runtime data — Debug/Clone derived for the
// write-meta construction, never part of the byte contract itself.

#[derive(Debug)]
pub struct WriteEntityMeta {
    pub entity_class: String,
    pub table: String,
    pub schema: String,
    pub columns: Vec<WriteColumn>,
    pub domain_order: Vec<String>,
    pub audit_trail: bool,
    /// RS-H6 item 1 — the emission control fact, propagated from the
    /// authoring meta: the governed write path's emission gate reads it
    /// exactly like the reference reads `op.meta.events`
    /// (deferred-transaction.ts:950).
    pub events: crate::meta::EventsMeta,
}

impl WriteEntityMeta {
    pub fn qualified(&self) -> String {
        format!("\"{}\".\"{}\"", self.schema, self.table)
    }

    pub fn col(&self, role: &str) -> Option<&WriteColumn> {
        self.columns.iter().find(|c| c.role == Some(role))
    }

    pub fn by_name(&self, name: &str) -> Option<&WriteColumn> {
        self.columns.iter().find(|c| c.name == name)
    }

    pub fn unique_domain(&self) -> Vec<&WriteColumn> {
        self.columns
            .iter()
            .filter(|c| c.unique && self.domain_order.contains(&c.name))
            .collect()
    }
}

/// Derive the write-path meta from the authoring macro's EntityMeta — the
/// single-declaration convergence (W2.2): the brick declares the entity ONCE
/// and both planes derive. Faithful port of `write_meta_from_decl`:
///
/// Column ordering — RUNTIME-plane truth, frozen by the write-path golden:
/// the entity's own columns first in declaration order (keys then domain),
/// audit infrastructure appended, deletable last. This is NOT the physical
/// DDL order the decl carries (audit-first) — the reference has the same
/// two-plane split, and the result projection serializes rows in meta order,
/// so this ordering IS the wire contract, byte-level.
///
/// version pg_type — the runtime plane carries the bigint flavor (golden-frozen:
/// result rows tag version as a bigint descriptor) even though the physical
/// DDL pin stays int4 — the reference's own two-plane divergence, mirrored.
pub fn write_meta_from_entity(meta: &EntityMeta) -> WriteEntityMeta {
    let audit_rank = |a: &str| -> usize {
        match a {
            "created_at" => 0,
            "created_by" => 1,
            "updated_at" => 2,
            "updated_by" => 3,
            "version" => 4,
            _ => 99,
        }
    };
    let deletable_rank = |d: &str| -> usize {
        match d {
            "deleted_at" => 0,
            "deleted_by" => 1,
            _ => 99,
        }
    };
    // anonymized_at — the system-owned erasure marker (piece 7.5) is neither
    // audit nor deletable, but the reference auto-derives it AFTER the whole
    // decorated inventory (entity-decorators.ts:1807-1820 — append-last),
    // so the runtime echo carries it in absolute tail position. Without the
    // split it would land in the own group ahead of the audit columns — the
    // declaration-order divergence the fle-erasure census measured.
    // Byte-neutral for every non-secured entity: the marker only exists
    // when secured columns are declared.
    let anonymized: Vec<_> = meta
        .columns
        .iter()
        .filter(|c| c.name == "anonymized_at")
        .collect();
    let own: Vec<_> = meta
        .columns
        .iter()
        .filter(|c| c.audit.is_none() && c.deletable.is_none() && c.name != "anonymized_at")
        .collect();
    let mut audit: Vec<_> = meta.columns.iter().filter(|c| c.audit.is_some()).collect();
    audit.sort_by_key(|c| audit_rank(c.audit.unwrap()));
    let mut deletable: Vec<_> = meta
        .columns
        .iter()
        .filter(|c| c.deletable.is_some())
        .collect();
    deletable.sort_by_key(|c| deletable_rank(c.deletable.unwrap()));

    let mut columns = Vec::new();
    for c in own
        .into_iter()
        .chain(audit)
        .chain(deletable)
        .chain(anonymized)
    {
        let role: Option<&'static str> = if c.name == "uuid" {
            Some("uuid")
        } else if c.key {
            Some("id")
        } else if let Some(a) = c.audit {
            Some(match a {
                "created_at" => "created_at",
                "created_by" => "created_by",
                "updated_at" => "updated_at",
                "updated_by" => "updated_by",
                "version" => "version",
                other => panic!("unknown audit discriminant {other}"),
            })
        } else {
            c.deletable.map(|d| match d {
                "deleted_at" => "deleted_at",
                "deleted_by" => "deleted_by",
                other => panic!("unknown deletable discriminant {other}"),
            })
        };
        let pg_type = if role == Some("version") {
            "int8".to_string()
        } else {
            c.pg_type.to_string()
        };
        let seq_bound = c.sequence.map(|seq| {
            let bound_name = format!("{}.{}", meta.table, c.name);
            crate::sequence_runtime::SeqBound {
                uuid: crate::meta_derivation::sequence_bound_uuid(&bound_name),
                name: bound_name,
                pattern: seq.pattern.to_string(),
                step: seq.step as i64,
                start: seq.start as i64,
                tz: seq.tz.map(|t| t.to_string()),
            }
        });
        columns.push(WriteColumn {
            name: c.name.to_string(),
            pg_type,
            role,
            unique: c.unique,
            key: c.key,
            write_mode: c.write_mode,
            seq_bound,
            length: c.length,
            field_secured: c.field_secured,
        });
    }
    // domain input excludes the entity handles — id/uuid are server-managed
    // identity, never writable domain data
    let handles: Vec<String> = columns
        .iter()
        .filter(|c| matches!(c.role, Some("id") | Some("uuid")))
        .map(|c| c.name.clone())
        .collect();
    let domain_order = columns
        .iter()
        .filter(|c| c.role.is_none())
        .map(|c| c.name.clone())
        .filter(|n| !handles.contains(n))
        .collect();
    WriteEntityMeta {
        entity_class: meta.entity_class.to_string(),
        table: meta.table.to_string(),
        schema: meta.schema.to_string(),
        columns,
        domain_order,
        audit_trail: meta.audit_trail,
        events: meta.events,
    }
}

// ─── JS-semantics helpers ───────────────────────────────────────────────────

pub fn instant_iso_millis_v(t: &time::OffsetDateTime) -> String {
    primebrick_core::instant_iso_millis(t)
}

/// Mirror of the reference delta conversion: bigint→number when safe,
/// decimal-string when precision would be lost; recursive in containers;
/// instants become JS-ISO strings (jsonb can only carry json values).
/// Operates on the closed Value model — uuid arrives pre-stringified by the
/// decode layer (the driver divergence documented in W2).
pub fn bigint_to_number(val: &Value) -> Value {
    match val {
        Value::BigInt(i) => {
            if let Ok(n) = i.to_string().parse::<i64>()
                && n.abs() <= MAX_SAFE_INTEGER
            {
                return Value::Number(n as f64);
            }
            Value::string(i.to_string())
        }
        Value::Instant(t) => Value::string(instant_iso_millis_v(t)),
        Value::Decimal(d) => Value::string(d.to_string()),
        Value::Array(items) => Value::Array(items.iter().map(bigint_to_number).collect()),
        Value::Object(entries) => Value::object(
            entries
                .iter()
                .map(|(k, v)| (k.to_string(), bigint_to_number(v))),
        ),
        other => other.clone(),
    }
}

fn canonical_for_eq(v: &Value) -> String {
    crate::migrations::manifest::canonical_json(v)
}

/// Per-key {old,new} over the keys of `new`; a key enters the delta when its
/// json serialization differs. Keys absent in `old` carry only `new` (the
/// reference drops undefined values at serialization time). Entry key order
/// is contract: {old,new} when both exist.
pub fn calculate_delta(
    old: &primebrick_core::OrderedObject,
    new: &primebrick_core::OrderedObject,
) -> primebrick_core::OrderedObject {
    let mut delta = primebrick_core::OrderedObject::new();
    for (key, new_raw) in new.iter() {
        let has_old = old.get(key).is_some();
        let new_val = bigint_to_number(new_raw);
        let old_val = if has_old {
            bigint_to_number(old.get(key).unwrap())
        } else {
            Value::Null
        };
        let differs = !has_old || canonical_for_eq(&old_val) != canonical_for_eq(&new_val);
        if differs {
            let entry = if has_old {
                Value::object([("old".to_string(), old_val), ("new".to_string(), new_val)])
            } else {
                Value::object([("new".to_string(), new_val)])
            };
            delta.insert(key, entry);
        }
    }
    delta
}

pub fn calculate_delta_with_forced(
    old: &primebrick_core::OrderedObject,
    new: &primebrick_core::OrderedObject,
    force_fields: &[&str],
) -> primebrick_core::OrderedObject {
    let mut delta = calculate_delta(old, new);
    for key in force_fields {
        if delta.get(key).is_none()
            && let Some(new_raw) = new.get(key)
        {
            delta.insert(
                *key,
                Value::object([
                    (
                        "old".to_string(),
                        bigint_to_number(old.get(key).unwrap_or(&Value::Null)),
                    ),
                    ("new".to_string(), bigint_to_number(new_raw)),
                ]),
            );
        }
    }
    delta
}

/// Mirror of repository.ts applyWriteOnlyAuditDelta (arch-object-storage
/// lane, ratified): the change is evidence — the write-only key stays in the
/// delta as bare fact-of-change, but the VALUES never persist at-rest, not
/// even ciphertext: no legitimate reader will ever exist for a never-readable
/// column, so preserving any representation is pure risk surface. Keys the
/// RETURNING exclusion kept out of the row-derived delta are re-added as
/// bare facts when the write actually touched them.
pub fn apply_write_only_audit_delta(
    meta: &WriteEntityMeta,
    delta: &mut primebrick_core::OrderedObject,
    touched_props: &[String],
) {
    for c in meta.columns.iter().filter(|c| c.write_mode == Some("only")) {
        if delta.get(&c.name).is_some() {
            delta.insert(&c.name, Value::object([]));
        }
        if touched_props.iter().any(|t| t == &c.name) && delta.get(&c.name).is_none() {
            delta.insert(&c.name, Value::object([]));
        }
    }
}

// ─── driver value codec — rows decode into the closed Value model ──────────

/// Decode one row into an insertion-ordered column→Value map. The decode is
/// OID-driven (the driver plane truth): int8 → BigInt, int4/int2 → Number,
/// bool → Bool, text/varchar → Str, timestamptz → Instant, uuid → Str
/// (stringified — the reference driver divergence, documented), json/jsonb →
/// the parsed json value. Unknown types fail loudly — never silent erosion.
pub fn decode_row(row: &tokio_postgres::Row) -> Result<primebrick_core::OrderedObject, String> {
    let mut out = primebrick_core::OrderedObject::new();
    for (i, col) in row.columns().iter().enumerate() {
        let name = col.name().to_string();
        let ty = col.type_();
        let v = decode_cell(row, i, ty)?;
        out.insert(name.as_str(), v);
    }
    Ok(out)
}

fn decode_cell(row: &tokio_postgres::Row, i: usize, ty: &Type) -> Result<Value, String> {
    Ok(match *ty {
        Type::INT8 => match row.get::<_, Option<i64>>(i) {
            Some(n) => Value::bigint(n),
            None => Value::Null,
        },
        Type::INT4 => match row.get::<_, Option<i32>>(i) {
            Some(n) => Value::Number(n as f64),
            None => Value::Null,
        },
        Type::INT2 => match row.get::<_, Option<i16>>(i) {
            Some(n) => Value::Number(n as f64),
            None => Value::Null,
        },
        Type::BOOL => match row.get::<_, Option<bool>>(i) {
            Some(b) => Value::Bool(b),
            None => Value::Null,
        },
        Type::TEXT | Type::VARCHAR | Type::NAME | Type::UNKNOWN | Type::BPCHAR => {
            match row.get::<_, Option<String>>(i) {
                Some(s) => Value::string(s),
                None => Value::Null,
            }
        }
        Type::TIMESTAMPTZ | Type::TIMESTAMP => {
            match row.get::<_, Option<time::OffsetDateTime>>(i) {
                Some(t) => Value::Instant(t),
                None => Value::Null,
            }
        }
        Type::UUID => match row.get::<_, Option<uuid::Uuid>>(i) {
            Some(u) => Value::string(u.to_string()),
            None => Value::Null,
        },
        Type::JSON | Type::JSONB => match row.get::<_, Option<JsonbText>>(i) {
            Some(j) => {
                primebrick_core::ext_json_parse(&j.0).map_err(|e| format!("jsonb decode: {e}"))?
            }
            None => Value::Null,
        },
        Type::NUMERIC => match row.get::<_, Option<NumericText>>(i) {
            Some(n) => Value::Decimal(primebrick_decimal::from_string(n.0.as_str())),
            None => Value::Null,
        },
        Type::DATE => match row.get::<_, Option<time::Date>>(i) {
            // hydration pin: date columns hydrate as ISO strings, NEVER a
            // datetime — the reference pin (date is not a Date)
            Some(d) => Value::string(format!(
                "{:04}-{:02}-{:02}",
                d.year(),
                d.month() as u8,
                d.day()
            )),
            None => Value::Null,
        },
        Type::FLOAT4 => match row.get::<_, Option<f32>>(i) {
            Some(n) => Value::Number(n as f64),
            None => Value::Null,
        },
        Type::FLOAT8 => match row.get::<_, Option<f64>>(i) {
            Some(n) => Value::Number(n),
            None => Value::Null,
        },
        ref other => return Err(format!("decode_cell: unmapped column type {other}")),
    })
}

/// PG numeric binary codec — base-10000 digits, documented wire format:
/// u16 ndigits, i16 weight (base-10000 digit positions relative to the
/// decimal point), u16 sign (0x0000 positive / 0x4000 negative), u16 dscale
/// (displayed fractional digits), then ndigits big-endian u16 digits.
/// Decode produces the exact scale-preserving string — never a float
/// intermediate, never precision erosion (the RS-W04 doctrine, binary twin).
pub fn numeric_binary_to_string(raw: &[u8]) -> Result<String, String> {
    if raw.len() < 8 {
        return Err("numeric binary: truncated header".to_string());
    }
    let ndigits = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let weight = i16::from_be_bytes([raw[2], raw[3]]) as i32;
    let sign = u16::from_be_bytes([raw[4], raw[5]]);
    let dscale = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    if raw.len() < 8 + ndigits * 2 {
        return Err("numeric binary: truncated digits".to_string());
    }
    let mut digits = Vec::with_capacity(ndigits);
    for i in 0..ndigits {
        digits.push(u16::from_be_bytes([raw[8 + i * 2], raw[9 + i * 2]]));
    }
    // Reconstruct: digit at index i carries value digits[i] × 10000^(weight-i).
    // Integer part: indices with position >= 0 (i <= weight); fractional: the rest.
    let mut int_part = String::new();
    if weight < 0 {
        int_part.push('0');
    } else {
        for i in 0..=(weight as usize) {
            let d = if i < digits.len() { digits[i] } else { 0 };
            if int_part.is_empty() {
                int_part.push_str(&d.to_string());
            } else {
                int_part.push_str(&format!("{d:04}"));
            }
        }
    }
    // fractional groups — cover the display scale AND any stored digits beyond it
    let first_frac_idx = weight + 1;
    let stored_frac_groups = if digits.len() as i32 > first_frac_idx {
        (digits.len() as i32 - first_frac_idx) as usize
    } else {
        0
    };
    let frac_groups = dscale.div_ceil(4).max(stored_frac_groups);
    let mut frac_raw = String::new();
    for g in 0..frac_groups {
        let idx = first_frac_idx + g as i32;
        let d = if idx >= 0 && (idx as usize) < digits.len() {
            digits[idx as usize]
        } else {
            0
        };
        frac_raw.push_str(&format!("{d:04}"));
    }
    while frac_raw.len() < dscale {
        frac_raw.push('0');
    }
    let frac_part = frac_raw[..dscale].to_string();
    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }
    out.push_str(&int_part);
    if dscale > 0 {
        out.push('.');
        out.push_str(&frac_part);
    }
    Ok(out)
}

/// Encode a scale-preserving decimal string into PG numeric binary — the
/// exact inverse, used for filter/parameter binding against numeric columns.
pub fn numeric_string_to_binary(text: &str) -> Result<Vec<u8>, String> {
    let (neg, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (int_str, frac_str) = match body.split_once('.') {
        Some((i, f)) => (i.to_string(), f.to_string()),
        None => (body.to_string(), String::new()),
    };
    if !int_str.chars().all(|c| c.is_ascii_digit()) || !frac_str.chars().all(|c| c.is_ascii_digit())
    {
        return Err(format!("numeric encode: malformed input {text}"));
    }
    let dscale = frac_str.len() as u16;
    // align: integer padded left to a multiple of 4 digits, frac padded right
    let int_padded = format!("{}{}", "0".repeat((4 - int_str.len() % 4) % 4), int_str);
    let frac_padded = format!("{}{}", frac_str, "0".repeat((4 - frac_str.len() % 4) % 4));
    let int_groups: Vec<u16> = if int_padded.chars().all(|c| c == '0') {
        Vec::new()
    } else {
        (0..int_padded.len() / 4)
            .map(|i| {
                int_padded[i * 4..i * 4 + 4]
                    .parse::<u16>()
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let frac_groups: Vec<u16> = (0..frac_padded.len() / 4)
        .map(|i| {
            frac_padded[i * 4..i * 4 + 4]
                .parse::<u16>()
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    // strip leading zero int groups (weight adjusts) and trailing zero frac groups
    let mut start = 0;
    while start < int_groups.len() && int_groups[start] == 0 {
        start += 1;
    }
    let int_groups = &int_groups[start..];
    let mut frac_groups = frac_groups;
    while frac_groups.last() == Some(&0) {
        frac_groups.pop();
    }
    let weight = int_groups.len() as i16 - 1;
    let mut digits: Vec<u16> = Vec::new();
    digits.extend_from_slice(int_groups);
    digits.extend_from_slice(&frac_groups);
    // trailing zero groups carry no value
    while digits.last() == Some(&0) && !digits.is_empty() {
        digits.pop();
    }
    let mut out = Vec::with_capacity(8 + digits.len() * 2);
    out.extend_from_slice(&(digits.len() as u16).to_be_bytes());
    out.extend_from_slice(&weight.to_be_bytes());
    out.extend_from_slice(&(if neg { 0x4000u16 } else { 0u16 }).to_be_bytes());
    out.extend_from_slice(&dscale.to_be_bytes());
    for d in digits {
        out.extend_from_slice(&d.to_be_bytes());
    }
    Ok(out)
}

/// jsonb binary codec — version byte 1 + utf8 json text (the documented PG
/// binary format), zero serde admissions. Text both ways; ordering preserved
/// on read because the parse is insertion-ordered.
#[derive(Debug)]
pub struct JsonbText(pub String);

impl<'a> tokio_postgres::types::FromSql<'a> for JsonbText {
    fn from_sql(
        ty: &Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        if *ty == Type::JSONB {
            if raw.is_empty() || raw[0] != 1 {
                return Err("jsonb binary: unsupported version".into());
            }
            Ok(JsonbText(String::from_utf8(raw[1..].to_vec())?))
        } else {
            Ok(JsonbText(String::from_utf8(raw.to_vec())?))
        }
    }

    fn accepts(ty: &Type) -> bool {
        matches!(*ty, Type::JSON | Type::JSONB)
    }
}

#[derive(Debug)]
pub struct NumericText(pub String);

impl<'a> tokio_postgres::types::FromSql<'a> for NumericText {
    fn from_sql(
        ty: &Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        let _ = ty;
        numeric_binary_to_string(raw)
            .map(NumericText)
            .map_err(|e| e.into())
    }

    fn accepts(ty: &Type) -> bool {
        matches!(*ty, Type::NUMERIC)
    }
}

impl ToSql for NumericText {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut bytes::BytesMut,
    ) -> Result<tokio_postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        let _ = ty;
        let bytes = numeric_string_to_binary(&self.0)?;
        out.extend_from_slice(&bytes);
        Ok(tokio_postgres::types::IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        matches!(*ty, Type::NUMERIC)
    }

    tokio_postgres::types::to_sql_checked!();
}

impl ToSql for JsonbText {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut bytes::BytesMut,
    ) -> Result<tokio_postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        if *ty == Type::JSONB {
            out.extend_from_slice(&[1u8]);
        }
        out.extend_from_slice(self.0.as_bytes());
        Ok(tokio_postgres::types::IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        matches!(*ty, Type::JSON | Type::JSONB)
    }

    tokio_postgres::types::to_sql_checked!();
}

// ─── parameter binding — type-exact per target column ───────────────────────

/// Bind a Value for a parameter slot whose target column carries the given
/// pg_type. tokio-postgres is strictly typed — the Rust type must match the
/// inferred PG type exactly; NULLs carry their type through typed Options.
/// The version-slot divergence (meta int8-flavor, physical int4) is pinned by
/// the caller passing the physical spelling — see execute_update.
pub fn bind_typed(value: &Value, pg_type: &str) -> Result<Box<dyn ToSql + Sync + Send>, String> {
    let base = pg_type
        .split('(')
        .next()
        .unwrap_or(pg_type)
        .trim()
        .to_lowercase();
    Ok(match base.as_str() {
        "int8" | "bigint" => Box::new(as_i64(value)?),
        "int4" | "integer" | "int" => Box::new(as_i32(value)?),
        "int2" | "smallint" => Box::new(as_i32(value)?.map(|n| n as i16)),
        "float4" | "float8" | "real" | "double precision" => Box::new(as_f64(value)?),
        "bool" | "boolean" => Box::new(match value {
            Value::Null => None,
            Value::Bool(b) => Some(*b),
            other => return Err(format!("bind bool: unexpected {other:?}")),
        }),
        "uuid" => Box::new(match value {
            Value::Null => None,
            Value::Str(s) => Some(uuid::Uuid::parse_str(s).map_err(|e| format!("bind uuid: {e}"))?),
            other => return Err(format!("bind uuid: unexpected {other:?}")),
        }),
        "timestamptz" | "timestamp" => Box::new(match value {
            Value::Null => None::<time::OffsetDateTime>,
            Value::Instant(t) => Some(*t),
            other => return Err(format!("bind timestamptz: unexpected {other:?}")),
        }),
        "numeric" | "decimal" => Box::new(match value {
            Value::Null => None::<NumericText>,
            Value::Str(txt) => Some(NumericText(txt.clone())),
            Value::Decimal(d) => Some(NumericText(primebrick_decimal::to_pg(d.clone()))),
            Value::Number(n) => Some(NumericText(format!("{n}"))),
            Value::BigInt(i) => Some(NumericText(i.to_string())),
            other => return Err(format!("bind numeric: unexpected {other:?}")),
        }),
        "date" => Box::new(match value {
            Value::Null => None::<time::Date>,
            Value::Str(txt) => {
                let parts: Vec<&str> = txt.split('-').collect();
                if parts.len() != 3 {
                    return Err(format!("bind date: malformed ISO date {txt}"));
                }
                let year = parts[0]
                    .parse::<i32>()
                    .map_err(|e| format!("bind date: {e}"))?;
                let month = parts[1]
                    .parse::<u8>()
                    .map_err(|e| format!("bind date: {e}"))?;
                let day = parts[2]
                    .parse::<u8>()
                    .map_err(|e| format!("bind date: {e}"))?;
                let month = time::Month::try_from(month).map_err(|e| format!("bind date: {e}"))?;
                Some(
                    time::Date::from_calendar_date(year, month, day)
                        .map_err(|e| format!("bind date: {e}"))?,
                )
            }
            other => return Err(format!("bind date: unexpected {other:?}")),
        }),
        "jsonb" | "json" => Box::new(match value {
            Value::Null => None::<JsonbText>,
            other => Some(JsonbText(primebrick_core::ext_json_stringify(other, None))),
        }),
        // text family — the default for varchar/text/name and anything
        // stringly: server-side casts handle the polymorphic slots
        _ => Box::new(match value {
            Value::Null => None::<String>,
            Value::Str(s) => Some(s.clone()),
            Value::Number(n) => Some(format!("{n}")),
            Value::BigInt(i) => Some(i.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            other => return Err(format!("bind text: unexpected {other:?}")),
        }),
    })
}

fn as_i64(value: &Value) -> Result<Option<i64>, String> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(Some(*n as i64)),
        Value::BigInt(i) => i
            .to_string()
            .parse::<i64>()
            .map(Some)
            .map_err(|e| format!("bind int8: {e}")),
        Value::Str(s) => s
            .parse::<i64>()
            .map(Some)
            .map_err(|e| format!("bind int8 from string: {e}")),
        other => Err(format!("bind int8: unexpected {other:?}")),
    }
}

fn as_i32(value: &Value) -> Result<Option<i32>, String> {
    Ok(as_i64(value)?.map(|n| n as i32))
}

fn as_f64(value: &Value) -> Result<Option<f64>, String> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(Some(*n)),
        Value::BigInt(i) => i
            .to_string()
            .parse::<f64>()
            .map(Some)
            .map_err(|e| format!("bind float: {e}")),
        other => Err(format!("bind float: unexpected {other:?}")),
    }
}

fn param_refs(params: &[Box<dyn ToSql + Sync + Send>]) -> Vec<&(dyn ToSql + Sync)> {
    params
        .iter()
        .map(|b| b.as_ref() as &(dyn ToSql + Sync))
        .collect()
}

// ─── audit write ────────────────────────────────────────────────────────────

/// Actor-name resolution for the audit snapshot — mirror of the reference
/// resolveActorName (entity-service.ts:419-457): ONE truthful lookup per
/// actor per process lifetime — the snapshot freezes the name at write time
/// by definition, so a cached resolution is never the wrong value for the
/// attribution semantics. `machine:<uuid>` actors resolve through
/// public.machine_profiles.name — checked BEFORE the uuid test, exactly like
/// the reference does (the machine rung of the ratified machine-identity
/// contract, DECISIONS 2026-12-29). Non-uuid actors self-describe (system,
/// migration-*, nats subjects — the raw value IS the name); uuid-shaped
/// actors resolve through public.user_profiles.display_name; unresolved
/// uuids cache as null (the read-path fallback belongs there — orphan actors
/// stay orphans).
/// The user lookup carries NO deleted filter — measured reference truth
/// (RS-W73): the Repository default `deletedRecords:EXCLUDED` only fires
/// when the entity meta declares a `deleted_at` column
/// (query-builder.ts:386 hasDeletedAtColumn) and UserProfileRefEntity does
/// NOT declare one, so the reference resolves soft-deleted users too.
/// Attribution is frozen history: a user deleted AFTER the action keeps
/// their name on the rows they wrote.
fn actor_name_cache()
-> &'static std::sync::RwLock<std::collections::HashMap<String, Option<String>>> {
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<String, Option<String>>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

async fn resolve_actor_name(
    conn: &impl tokio_postgres::GenericClient,
    actor: &str,
) -> Option<String> {
    if let Ok(guard) = actor_name_cache().read()
        && let Some(cached) = guard.get(actor)
    {
        return cached.clone();
    }
    let uuid_shaped = actor.len() == 36
        && actor.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    let name = if let Some(machine_uuid) = actor.strip_prefix("machine:") {
        // the machine rung — exactly the reference order: the namespaced
        // machine actor resolves through the platform machine registry BEFORE
        // the uuid test; miss (revoked/hard-deleted machine) degrades to null.
        // typed param, never a text cast — same driver-inference law as below.
        let actor_uuid = uuid::Uuid::parse_str(machine_uuid).ok();
        match conn
            .query(
                "SELECT name FROM public.machine_profiles WHERE uuid = $1",
                &[&actor_uuid],
            )
            .await
        {
            Ok(rows) => rows.first().and_then(|r| r.get::<_, Option<String>>(0)),
            Err(_) => None,
        }
    } else if !uuid_shaped {
        Some(actor.to_string())
    } else {
        // typed param, never a text cast: PG infers the parameter type from
        // the uuid comparison and a bare &str serializes wrong (the driver
        // encodes what the inferred type demands, not what rust happens to hold)
        let actor_uuid = uuid::Uuid::parse_str(actor).ok();
        match conn
            .query(
                "SELECT display_name FROM public.user_profiles WHERE uuid = $1",
                &[&actor_uuid],
            )
            .await
        {
            Ok(rows) => rows.first().and_then(|r| r.get::<_, Option<String>>(0)),
            Err(_) => None,
        }
    };
    if let Ok(mut cache) = actor_name_cache().write() {
        cache.insert(actor.to_string(), name.clone());
    }
    name
}

/// Mirror of makeTableAuditPort: a plain INSERT into `<table>_audit` with
/// changed_at stamped server-side via clock_timestamp(). entity_id is omitted
/// entirely when None. The write is GATED on the entity carrying the trail
/// (meta.audit_trail) — mirror of the reference `@AuditTrail()` gating.
#[allow(clippy::too_many_arguments)] // the parameter list IS the reference signature — bundling would invent structure
pub async fn write_audit_row(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    entity_id: Option<&Value>,
    entity_uuid: &str,
    action: &str,
    changed_by: &str,
    version: &Value,
    delta: &primebrick_core::OrderedObject,
) -> Result<(), DalError> {
    if !meta.audit_trail {
        return Ok(());
    }
    let mut cols: Vec<String> = Vec::new();
    let mut params_sql: Vec<String> = Vec::new();
    let mut vals: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();

    // positional slots are assigned in push order — the reference layout:
    // entity_id?, entity_uuid, action, changed_at inline, changed_by,
    // changed_by_name, version, delta
    if let Some(id) = entity_id {
        cols.push("\"entity_id\"".to_string());
        vals.push(bind_typed(id, "int8").map_err(dal_plain)?);
        params_sql.push(format!("${}", vals.len()));
    }
    cols.push("\"entity_uuid\"".to_string());
    vals.push(bind_typed(&Value::string(entity_uuid), "uuid").map_err(dal_plain)?);
    params_sql.push(format!("${}", vals.len()));
    cols.push("\"action\"".to_string());
    vals.push(Box::new(Some(action.to_string())));
    params_sql.push(format!("${}", vals.len()));
    cols.push("\"changed_at\"".to_string());
    params_sql.push("clock_timestamp()".to_string());
    cols.push("\"changed_by\"".to_string());
    vals.push(Box::new(Some(changed_by.to_string())));
    params_sql.push(format!("${}", vals.len()));
    cols.push("\"changed_by_name\"".to_string());
    vals.push(Box::new(resolve_actor_name(conn, changed_by).await));
    params_sql.push(format!("${}", vals.len()));
    cols.push("\"version\"".to_string());
    vals.push(bind_typed(version, "int4").map_err(dal_plain)?);
    params_sql.push(format!("${}", vals.len()));
    cols.push("\"delta\"".to_string());
    vals.push(Box::new(Some(JsonbText(
        primebrick_core::ext_json_stringify(&Value::Object(delta.clone()), None),
    ))));
    params_sql.push(format!("${}", vals.len()));

    let sql = format!(
        "INSERT INTO \"{}\".\"{}_audit\" ({}) VALUES ({})",
        meta.schema,
        meta.table,
        cols.join(", "),
        params_sql.join(", ")
    );
    let refs = param_refs(&vals);
    conn.execute(&sql, &refs).await.map_err(|e| DalError {
        detail: None,
        js_name: None,
        code: None,
        message: crate::migrations::engine::bare_server_message(&e),
    })?;
    Ok(())
}

fn dal_plain(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: None,
        code: None,
        message,
    }
}

// ─── hydration + projection shaping ─────────────────────────────────────────

/// The returned projection: declaration order, surrogate id EXCLUDED —
/// key order is contract.
pub fn shape_result(
    meta: &WriteEntityMeta,
    raw_row: &primebrick_core::OrderedObject,
) -> primebrick_core::OrderedObject {
    let mut out = primebrick_core::OrderedObject::new();
    for c in &meta.columns {
        if c.role == Some("id") {
            continue;
        }
        if let Some(v) = raw_row.get(&c.name) {
            out.insert(&c.name, v.clone());
        }
    }
    out
}

fn full_row(
    meta: &WriteEntityMeta,
    raw_row: &primebrick_core::OrderedObject,
) -> primebrick_core::OrderedObject {
    let mut out = primebrick_core::OrderedObject::new();
    for c in &meta.columns {
        if let Some(v) = raw_row.get(&c.name) {
            out.insert(&c.name, v.clone());
        }
    }
    out
}

// ─── the write operations ───────────────────────────────────────────────────

/// RS-W41 — seq-bound columns force the transaction envelope exactly like
/// the reference (repository.ts:2183-2196): the counter claim and the entity
/// write are ONE atomic unit — a failing write rolls the range back, no
/// holes no doubles. Resolution mutates the payload copy BEFORE key
/// derivation: an omission-allocated column becomes a plain rendered
/// literal, indistinct from user input for everything downstream. The
/// signature takes `&mut Client` because opening the envelope is a
/// connection-state mutation — enforcement is constructive, never caller
/// discipline.
pub async fn execute_add(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
    fle_custody: Option<&dyn crate::field_write_path::FieldKeyCustody>,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let has_seq = meta.columns.iter().any(|c| c.seq_bound.is_some());
    // FLE envelope composition (piece 4 ratified, W-SEQNOW.1 mirror): the tx
    // envelope fires when seq-bound OR secured writes are attempted — the
    // prelim partition rides the payload keys exactly like the reference;
    // plain writes keep the legacy autocommit path, zero regression.
    let prelim_keys: Vec<String> = payload.iter().map(|(k, _)| k.to_string()).collect();
    let (_, prelim_secured) = crate::field_write_path::partition_secured_keys(meta, &prelim_keys);
    let needs_envelope = has_seq || !prelim_secured.is_empty();
    if !needs_envelope {
        return execute_add_inner(conn, meta, payload, actor, fle_custody).await;
    }
    let mut resolved = payload.clone();
    // The reference's lazy mini-tx IS raw transaction-control statements on
    // the shared connection (repository.ts:641 `client.query("BEGIN")`) —
    // the transaction is a property of the connection, never of a client
    // object. tokio-postgres type-level Transaction would demand &mut and a
    // lane-wide cascade for zero semantic gain: the byte-faithful mirror is
    // the same BEGIN/COMMIT/ROLLBACK the reference sends, awaited in order
    // inside this body so no interleaving can exist. Nesting (the caller's
    // tx owning the boundary) is the reference's tx-bound path — the lane
    // has no tx-bound callers yet; the lazy mini-tx is the whole scope.
    conn.batch_execute("BEGIN").await.map_err(pg_bare)?;
    let outcome: Result<primebrick_core::OrderedObject, DalError> = async {
        crate::sequence_runtime::resolve_seq_columns(conn, meta, &mut resolved, "create", actor)
            .await?;
        execute_add_inner(conn, meta, &resolved, actor, fle_custody).await
    }
    .await;
    match outcome {
        Ok(row) => {
            conn.batch_execute("COMMIT").await.map_err(pg_bare)?;
            Ok(row)
        }
        Err(err) => {
            let _ = conn.batch_execute("ROLLBACK").await;
            Err(err)
        }
    }
}

async fn execute_add_inner(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
    fle_custody: Option<&dyn crate::field_write_path::FieldKeyCustody>,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let all_keys: Vec<String> = payload
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| meta.by_name(k).is_none() || meta.by_name(k).unwrap().role != Some("id"))
        .collect();

    if all_keys.is_empty() {
        return Err(validation_error(
            "add: no columns to insert (all undefined?)".to_string(),
        ));
    }

    // FLE split (piece 4.1 ratified): secured columns NEVER enter the base
    // INSERT — the base row physically cannot carry them. The subject must
    // be known before sealing: uuid v7 is total applicative identity, so an
    // omitted uuid is generated app-side here and rides the base insert.
    let (mut keys, secured_names) =
        crate::field_write_path::partition_secured_keys(meta, &all_keys);
    let mut owned_payload;
    let payload = if secured_names.is_empty() {
        payload.clone()
    } else {
        if fle_custody.is_none() {
            return Err(crate::field_write_path::fle_custody_not_configured_error(
                format!(
                    "add on secured fields of \"{}\".\"{}\" without an injected custody port — sealing is impossible, so the write is impossible (fail-closed by construction)",
                    meta.schema, meta.table
                ),
            ));
        }
        if meta.col("uuid").is_none() {
            return Err(crate::field_write_path::fle_subject_required_error(
                format!(
                    "add: {} declares secured fields but has no uuid column — the key subject cannot exist",
                    meta.entity_class
                ),
            ));
        }
        owned_payload = payload.clone();
        if matches!(owned_payload.get("uuid"), None | Some(Value::Null)) {
            owned_payload.insert("uuid", Value::string(crate::types_uuid::new_uuid_v7()));
            keys.insert(0, "uuid".to_string());
        }
        owned_payload
    };
    let fle_subject = if secured_names.is_empty() {
        None
    } else {
        payload
            .get("uuid")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };

    let mut cols_sql: Vec<String> = Vec::new();
    let mut params_sql: Vec<String> = Vec::new();
    let mut vals: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();
    let mut attempted: BTreeMap<String, (usize, String)> = BTreeMap::new();

    for k in &keys {
        let Some(col) = meta.by_name(k) else {
            return Err(validation_error(format!(
                "add: unknown column/property {k}"
            )));
        };
        cols_sql.push(format!("\"{}\"", col.name));
        let v = payload.get(k).unwrap();
        vals.push(bind_typed(v, &col.pg_type).map_err(dal_plain)?);
        params_sql.push(format!("${}", vals.len()));
        attempted.insert(k.clone(), (vals.len(), col.pg_type.clone()));
    }

    // audit stamping — only when absent from the payload
    for role in ["created_at", "updated_at"] {
        if let Some(c) = meta.col(role)
            && !keys.contains(&c.name)
        {
            cols_sql.push(format!("\"{}\"", c.name));
            params_sql.push("clock_timestamp()".to_string());
        }
    }
    for role in ["created_by", "updated_by"] {
        if let Some(c) = meta.col(role)
            && !keys.contains(&c.name)
        {
            cols_sql.push(format!("\"{}\"", c.name));
            vals.push(Box::new(Some(actor.to_string())));
            params_sql.push(format!("${}", vals.len()));
        }
    }

    // write-only columns never ride the RETURNING — write-never-read means
    // the echo cannot carry them, and the row-derived audit delta is base
    // truth only (the fact-of-change entries are re-added bare downstream).
    // secured columns never ride it either — the base row physically cannot
    // carry them (enforcement by construction): the projection is base truth.
    let returning_cols: Vec<&str> = meta
        .columns
        .iter()
        .filter(|c| c.write_mode != Some("only") && !c.field_secured)
        .map(|c| c.name.as_str())
        .collect();
    let returning = returning_cols
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let insert_sql = format!(
        "INSERT INTO {} ({}) VALUES ({})",
        meta.qualified(),
        cols_sql.join(", "),
        params_sql.join(", ")
    );

    let unique_cols: Vec<&WriteColumn> = meta
        .unique_domain()
        .into_iter()
        .filter(|c| attempted.contains_key(&c.name))
        .collect();

    let sql = if unique_cols.is_empty() {
        format!("{insert_sql}\n  RETURNING {returning}")
    } else {
        let mut whens_c = Vec::new();
        let mut whens_k = Vec::new();
        let mut preds = Vec::new();
        for c in &unique_cols {
            let (ix, _) = attempted[&c.name];
            let reference = format!("${ix}");
            let pred = format!(
                "(t.\"{}\" IS NOT DISTINCT FROM {reference} AND {reference}::text IS NOT NULL)",
                c.name
            );
            whens_c.push(format!("WHEN {pred} THEN '{}'", c.name));
            whens_k.push(format!(
                "WHEN {pred} THEN jsonb_build_object('{}', {reference}::text)",
                c.name
            ));
            preds.push(pred);
        }
        let cases = format!(
            "         CASE {} END AS c_constraint,\n         CASE {} END AS c_keys",
            whens_c.join(" "),
            whens_k.join(" ")
        );
        let where_sql = if preds.len() > 1 {
            format!("  WHERE {}", preds.join("\n    OR "))
        } else {
            format!("  WHERE {}", preds[0])
        };
        format!(
            "WITH ins AS (\n  {insert_sql}\n  ON CONFLICT DO NOTHING\n  RETURNING {returning}\n),\nconflict AS (\n  SELECT t.\"uuid\" AS c_uuid, t.\"deleted_at\" AS c_deleted_at,\n{cases}\n  FROM {} t\n{where_sql}\n  LIMIT 1\n),\nraised AS (\n  SELECT public.pg_raise(\n    CASE WHEN c.c_deleted_at IS NULL THEN 'ERR04' ELSE 'ERR05' END,\n    'add: unique constraint violation on {}',\n    jsonb_build_object(\n      'entity', '{}',\n      'table', '{}.{}',\n      'uuid', c.c_uuid::text,\n      'constraint', c.c_constraint,\n      'keys', c.c_keys\n    )::text\n  ) AS _raised\n  FROM conflict c\n)\nSELECT ins.* FROM ins WHERE NOT EXISTS (SELECT 1 FROM raised)",
            meta.qualified(),
            meta.entity_class,
            meta.entity_class,
            meta.schema,
            meta.table,
        )
    };

    let refs = param_refs(&vals);
    let rows = conn.query(&sql, &refs).await.map_err(pg_bare)?;
    if rows.is_empty() {
        return Err(not_found_error(format!(
            "add: no row returned for {}",
            meta.entity_class
        )));
    }
    let raw = decode_row(&rows[0]).map_err(dal_plain)?;

    // FLE ext write: seal app-side and upsert the ext row on the SAME
    // connection as the base insert — the envelope guarantees key row +
    // base row + ext row commit atomically. RAM query index write-through
    // is the W54 query-plane frontier, ledgered — never silent absence.
    let mut fle_sealed: Option<Vec<(String, Option<String>)>> = None;
    if !secured_names.is_empty() {
        let custody = fle_custody.expect("custody presence validated at the split");
        let subject = fle_subject.as_deref().unwrap_or("");
        let dek = custody.resolve_dek(conn, &meta.schema, subject).await?;
        let sealed = crate::field_write_path::seal_secured_values(
            &meta.schema,
            &dek,
            subject,
            &secured_names,
            &payload,
        )?;
        crate::field_write_path::write_ext_row(conn, &meta.schema, &meta.table, subject, &sealed)
            .await?;
        // RAM query index write-through (piece 6): the plaintext of the hot
        // columns is already in hand at seal time — zero extra decrypt, same
        // operation. Eager by design: phantom entries never surface (final
        // rows always come through SQL composition), missing entries would
        // make queries lie. Create stamps version 1.
        let plaintext: Vec<(String, Value)> = secured_names
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    payload.get(name.as_str()).cloned().unwrap_or(Value::Null),
                )
            })
            .collect();
        crate::ram_index::ram_index_write_through(
            &meta.schema,
            &meta.table,
            subject,
            &plaintext,
            Some(1),
        );
        fle_sealed = Some(sealed);
    }

    let entity_id = raw.get("id").cloned();
    let entity_uuid = match raw.get("uuid") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let row_for_delta = full_row(meta, &raw);
    let mut delta = calculate_delta(&primebrick_core::OrderedObject::new(), &row_for_delta);
    // FLE (piece 7 ratified): the audit carries the CIPHERTEXT representation
    // of secured writes — never plaintext, never absence: the change is
    // evidence, and crypto-shredding kills the whole history simultaneously.
    if let Some(sealed) = &fle_sealed {
        for (name, cipher) in sealed {
            let wire = match cipher {
                Some(c) => Value::string(c.clone()),
                None => Value::Null,
            };
            let mut entry = primebrick_core::OrderedObject::new();
            entry.insert("new", wire);
            delta.insert(name, Value::Object(entry));
        }
    }
    apply_write_only_audit_delta(meta, &mut delta, &keys);
    write_audit_row(
        conn,
        meta,
        entity_id.as_ref(),
        &entity_uuid,
        "INSERT",
        actor,
        raw.get("version").unwrap_or(&Value::Number(1.0)),
        &delta,
    )
    .await?;
    Ok(shape_result(meta, &raw))
}

fn pg_bare(err: tokio_postgres::Error) -> DalError {
    // PG-originated: the sqlstate travels as the code, the bare server
    // message as the text — the testee renders the reference error shape
    DalError {
        detail: err
            .as_db_error()
            .and_then(|d| d.detail().map(|s| s.to_string())),
        js_name: None,
        code: err.as_db_error().map(|d| sqlstate_static(d.code().code())),
        message: crate::migrations::engine::bare_server_message(&err),
    }
}

fn sqlstate_static(code: &str) -> &'static str {
    // sqlstates are 5-char protocol tokens — the error shape needs a static
    // lifetime; the small set of contractual codes is enumerated, everything
    // else leaks a box once per unique code (bounded, protocol-sized)
    match code {
        "ERR01" => "ERR01",
        "ERR02" => "ERR02",
        "ERR03" => "ERR03",
        "ERR04" => "ERR04",
        "ERR05" => "ERR05",
        "ERR10" => "ERR10",
        other => Box::leak(other.to_string().into_boxed_str()),
    }
}

async fn disambiguate_zero_rows(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    conds: &[(String, Value, String)],
    expected_version: &Value,
) -> Result<(), DalError> {
    // conds: (column, value, pg_type) — identity fields
    let mut vals: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();
    let mut where_parts = Vec::new();
    for (k, v, ty) in conds {
        vals.push(bind_typed(v, ty).map_err(dal_plain)?);
        where_parts.push(format!("\"{k}\" = ${}", vals.len()));
    }
    let sql = format!(
        "SELECT 1 FROM {} WHERE {} LIMIT 1",
        meta.qualified(),
        where_parts.join(" AND ")
    );
    let refs = param_refs(&vals);
    let rows = conn.query(&sql, &refs).await.map_err(pg_bare)?;
    if rows.is_empty() {
        for (k, v, ty) in conds {
            let one: Vec<Box<dyn ToSql + Sync + Send>> =
                vec![bind_typed(v, ty).map_err(dal_plain)?];
            let sql2 = format!(
                "SELECT 1 FROM {} WHERE \"{k}\" = $1 LIMIT 1",
                meta.qualified()
            );
            let refs2 = param_refs(&one);
            let rows2 = conn.query(&sql2, &refs2).await.map_err(pg_bare)?;
            if !rows2.is_empty() {
                return Err(validation_error(format!(
                    "Entity {}: identity mismatch — a row exists for {k} but the supplied identity fields do not converge on it.",
                    meta.entity_class
                )));
            }
        }
        return Err(record_vanished_error(format!(
            "Entity {}: record vanished — the row was deleted by another writer between read and write.",
            meta.entity_class
        )));
    }
    let ver_text = match expected_version {
        Value::Number(n) => format!("{n}"),
        Value::BigInt(i) => i.to_string(),
        other => format!("{other:?}"),
    };
    let ver_text = ver_text.trim_end_matches(".0").to_string();
    let raise_sql = format!(
        "DO $$ BEGIN RAISE EXCEPTION 'Optimistic Concurrency Violation' USING ERRCODE = 'ERR01', DETAIL = 'The record exists but the provided version ({ver_text}) does not match the current version of {}.'; END $$;",
        meta.entity_class
    );
    let _ = conn.execute(&raise_sql, &[]).await.map_err(pg_bare)?;
    Err(validation_error(format!(
        "Entity {}: disambiguation failed to raise ERR01",
        meta.entity_class
    )))
}

fn extract_version(
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
) -> Result<Option<Value>, DalError> {
    if meta.col("version").is_none() {
        return Ok(None);
    }
    match payload.get("version") {
        None | Some(Value::Null) => Err(missing_version_error(format!(
            "Auditable entity write requires a 'version' field; entity {} is auditable but no version was provided.",
            meta.entity_class
        ))),
        Some(v) => Ok(Some(v.clone())),
    }
}

async fn preselect(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    uuid_value: &Value,
) -> Result<Option<primebrick_core::OrderedObject>, DalError> {
    let sql = format!("SELECT * FROM {} WHERE \"uuid\" = $1", meta.qualified());
    let param = bind_typed(uuid_value, "uuid").map_err(dal_plain)?;
    let refs: Vec<&(dyn ToSql + Sync)> = vec![param.as_ref()];
    let rows = conn.query(&sql, &refs).await.map_err(pg_bare)?;
    if rows.is_empty() {
        Ok(None)
    } else {
        Ok(Some(decode_row(&rows[0]).map_err(dal_plain)?))
    }
}

/// RS-W41 — seq directives on update reallocate explicitly in-transaction,
/// same envelope as execute_add (mirror of repository.ts:3509-3526).
pub async fn execute_update(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
    fle_custody: Option<&dyn crate::field_write_path::FieldKeyCustody>,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let has_seq = meta.columns.iter().any(|c| c.seq_bound.is_some());
    // FLE envelope composition — same discipline as execute_add: seq-bound
    // OR secured writes force the envelope; plain updates keep autocommit.
    let prelim_keys: Vec<String> = payload.iter().map(|(k, _)| k.to_string()).collect();
    let (_, prelim_secured) = crate::field_write_path::partition_secured_keys(meta, &prelim_keys);
    let needs_envelope = has_seq || !prelim_secured.is_empty();
    if !needs_envelope {
        return execute_update_inner(conn, meta, payload, actor, fle_custody).await;
    }
    let mut resolved = payload.clone();
    // same raw-statement mini-tx discipline as execute_add — byte-faithful
    // mirror of the reference's lazy envelope.
    conn.batch_execute("BEGIN").await.map_err(pg_bare)?;
    let outcome: Result<primebrick_core::OrderedObject, DalError> = async {
        crate::sequence_runtime::resolve_seq_columns(conn, meta, &mut resolved, "update", actor)
            .await?;
        execute_update_inner(conn, meta, &resolved, actor, fle_custody).await
    }
    .await;
    match outcome {
        Ok(row) => {
            conn.batch_execute("COMMIT").await.map_err(pg_bare)?;
            Ok(row)
        }
        Err(err) => {
            let _ = conn.batch_execute("ROLLBACK").await;
            Err(err)
        }
    }
}

async fn execute_update_inner(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
    fle_custody: Option<&dyn crate::field_write_path::FieldKeyCustody>,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let expected_version = extract_version(meta, payload)?;
    let uuid_value = payload.get("uuid").cloned().unwrap_or(Value::Null);

    let remaining: Vec<(String, Value)> = payload
        .iter()
        .filter(|(k, _)| *k != "uuid" && *k != "version")
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let all_user_fields: Vec<String> = meta
        .domain_order
        .iter()
        .filter(|k| remaining.iter().any(|(rk, _)| rk.as_str() == k.as_str()))
        .cloned()
        .collect();
    if all_user_fields.is_empty() {
        return Err(validation_error("update: no fields to update".to_string()));
    }

    // FLE split (piece 4.1): secured fields never enter the base SET clause
    // — they ride the ext row through the same key, never rotated (piece 2
    // fork C: resolution is get-or-create — a pre-existing row first-touched
    // here legitimately mints, every later update reuses).
    let (user_fields, secured_names) =
        crate::field_write_path::partition_secured_keys(meta, &all_user_fields);
    if !secured_names.is_empty() {
        if fle_custody.is_none() {
            return Err(crate::field_write_path::fle_custody_not_configured_error(
                format!(
                    "update on secured fields of \"{}\".\"{}\" without an injected custody port — sealing is impossible, so the write is impossible (fail-closed by construction)",
                    meta.schema, meta.table
                ),
            ));
        }
        if matches!(uuid_value, Value::Null) {
            return Err(crate::field_write_path::fle_subject_required_error(
                format!(
                    "update: {} writes secured fields without the row subject — uuid v7 is the total applicative identity (never a silent pre-read)",
                    meta.entity_class
                ),
            ));
        }
    }

    let old = preselect(conn, meta, &uuid_value).await?;

    // Write-once freeze (W-WMODE.1) — mirror of repository.ts:3643-3675: once
    // a write-once column holds a value ANY write touching it is rejected —
    // same-value rewrite and clearing included, no correction path. A touch =
    // the payload key present (null-out IS a touch); "holds a value" = the
    // current cell is neither null nor empty-string — the until-set lifecycle
    // opens exactly while the column is empty. The raise lands BEFORE any
    // write SQL: the rejection is atomic by construction.
    let write_once_touched: Vec<&WriteColumn> = meta
        .columns
        .iter()
        .filter(|c| c.write_mode == Some("once") && user_fields.contains(&c.name))
        .collect();
    if !write_once_touched.is_empty()
        && let Some(old_row) = old.as_ref()
    {
        let frozen: Vec<&WriteColumn> = write_once_touched
            .iter()
            .filter(|c| match old_row.get(&c.name) {
                None | Some(Value::Null) => false,
                Some(Value::Str(s)) => !s.is_empty(),
                Some(_) => true,
            })
            .copied()
            .collect();
        if !frozen.is_empty() {
            let plural = frozen.len() > 1;
            let names = frozen
                .iter()
                .map(|c| format!("{}.{}", meta.entity_class, c.name))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(validation_error(format!(
                "update: write-once column{} {} already hold{} a value — the write-once lifecycle is absolute (no correction path)",
                if plural { "s" } else { "" },
                names,
                if plural { "" } else { "s" },
            )));
        }
    }

    let mut vals: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();
    vals.push(Box::new(Some(actor.to_string()))); // $1 updated_by
    let mut slots: BTreeMap<String, usize> = BTreeMap::new();
    for k in &user_fields {
        let v = remaining
            .iter()
            .find(|(rk, _)| rk == k)
            .map(|(_, rv)| rv.clone())
            .unwrap();
        let col = meta.by_name(k).unwrap();
        vals.push(bind_typed(&v, &col.pg_type).map_err(dal_plain)?);
        slots.insert(k.clone(), vals.len());
    }
    vals.push(bind_typed(&uuid_value, "uuid").map_err(dal_plain)?);
    let key_ix = vals.len();
    // version slot — physical int4 pin despite the int8 runtime flavor (the
    // two-plane divergence, mirrored exactly)
    vals.push(
        bind_typed(expected_version.as_ref().unwrap_or(&Value::Null), "int4").map_err(dal_plain)?,
    );
    let ver_ix = vals.len();

    let mut set_parts = vec![
        "\"updated_at\" = clock_timestamp()".to_string(),
        "\"updated_by\" = $1".to_string(),
        "\"version\" = \"version\" + 1".to_string(),
    ];
    for k in &user_fields {
        set_parts.push(format!("\"{k}\" = ${}", slots[k]));
    }
    let set_sql = set_parts.join(", ");

    // write-only columns never ride the RETURNING — write-never-read means
    // the echo cannot carry them, and the row-derived audit delta is base
    // truth only (the fact-of-change entries are re-added bare downstream).
    let returning_cols: Vec<&str> = meta
        .columns
        .iter()
        .filter(|c| c.write_mode != Some("only") && !c.field_secured)
        .map(|c| c.name.as_str())
        .collect();
    let returning = returning_cols
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let unique_changed: Vec<&WriteColumn> = meta
        .unique_domain()
        .into_iter()
        .filter(|c| user_fields.contains(&c.name))
        .collect();
    let mut conflict_cte = String::new();
    let mut not_exists = String::new();
    if !unique_changed.is_empty() {
        let mut whens_c = Vec::new();
        let mut whens_k = Vec::new();
        let mut preds = Vec::new();
        for c in &unique_changed {
            let ix = slots[&c.name];
            let pred = format!(
                "(t.\"{}\" IS NOT DISTINCT FROM ${ix} AND ${ix}::text IS NOT NULL)",
                c.name
            );
            whens_c.push(format!("WHEN {pred} THEN '{}'", c.name));
            whens_k.push(format!(
                "WHEN {pred} THEN jsonb_build_object('{}', ${ix}::text)",
                c.name
            ));
            preds.push(pred);
        }
        let cases = format!(
            "         CASE {} END AS c_constraint,\n         CASE {} END AS c_keys",
            whens_c.join(" "),
            whens_k.join(" ")
        );
        let or_sql = preds.join(" OR ");
        conflict_cte = format!(
            "conflict AS (\n  SELECT t.\"uuid\" AS c_uuid, t.\"deleted_at\" AS c_deleted_at,\n{cases}\n  FROM t0, {} t\n  WHERE t.\"uuid\" IS DISTINCT FROM ${key_ix}\n    AND ({or_sql})\n  LIMIT 1\n),\nraised AS (\n  SELECT public.pg_raise(\n    CASE WHEN c.c_deleted_at IS NULL THEN 'ERR04' ELSE 'ERR05' END,\n    'update: unique constraint violation on {}',\n    jsonb_build_object(\n      'entity', '{}',\n      'table', '{}.{}',\n      'uuid', c.c_uuid::text,\n      'constraint', c.c_constraint,\n      'keys', c.c_keys\n    )::text\n  ) AS _raised\n  FROM conflict c\n),\n",
            meta.qualified(),
            meta.entity_class,
            meta.entity_class,
            meta.schema,
            meta.table,
        );
        not_exists = "\n    AND NOT EXISTS (SELECT 1 FROM raised)".to_string();
    }

    let sql = format!(
        "WITH matched AS (\n  SELECT * FROM {} WHERE \"uuid\" = ${key_ix}\n),\nguard AS (\n  SELECT public.pg_raise(\n    'ERR10',\n    'update: identity match resolved to multiple rows',\n    jsonb_build_object(\n      'table', '\"{}\".\"{}\"',\n      'match', jsonb_build_object('uuid', ${key_ix}::text)\n    )::text\n  ) AS _raised\n  WHERE (SELECT count(*) FROM matched) > 1\n),\nt0 AS (\n  SELECT * FROM matched WHERE 1=1 AND \"version\" = ${ver_ix}\n),\n{conflict_cte}upd AS (\n  UPDATE {} SET {set_sql} WHERE \"uuid\" = ${key_ix} AND \"version\" = ${ver_ix}{not_exists}\n  RETURNING {returning}\n)\nSELECT * FROM upd",
        meta.qualified(),
        meta.schema,
        meta.table,
        meta.qualified(),
    );

    let refs = param_refs(&vals);
    let rows = conn.query(&sql, &refs).await.map_err(pg_bare)?;
    if rows.is_empty() {
        disambiguate_zero_rows(
            conn,
            meta,
            &[("uuid".to_string(), uuid_value.clone(), "uuid".to_string())],
            expected_version.as_ref().unwrap(),
        )
        .await?;
        unreachable!("disambiguation always errors");
    }
    let raw = decode_row(&rows[0]).map_err(dal_plain)?;

    // FLE ext write — the update RE-SEALS WITH THE SAME KEY, never rotates
    // (piece 2 fork C): resolution is get-or-create, so a pre-existing row
    // first-touched here legitimately mints, and every later update reuses.
    // The audit reads the OLD ciphertexts first — the change surfaces as
    // ciphertext→ciphertext, plaintext never (piece 7 ratified).
    let mut fle_sealed: Option<Vec<(String, Option<String>)>> = None;
    let mut fle_old_ciphers: Vec<(String, Option<String>)> = Vec::new();
    if !secured_names.is_empty() {
        let custody = fle_custody.expect("custody presence validated at the split");
        let subject = match &uuid_value {
            Value::Str(s) => s.clone(),
            _ => unreachable!("uuid presence validated at the split"),
        };
        let remaining_obj: primebrick_core::OrderedObject = remaining.iter().cloned().collect();
        fle_old_ciphers = crate::field_write_path::read_ext_row(
            conn,
            &meta.schema,
            &meta.table,
            &subject,
            &secured_names,
        )
        .await?;
        let dek = custody.resolve_dek(conn, &meta.schema, &subject).await?;
        let sealed = crate::field_write_path::seal_secured_values(
            &meta.schema,
            &dek,
            &subject,
            &secured_names,
            &remaining_obj,
        )?;
        crate::field_write_path::write_ext_row(conn, &meta.schema, &meta.table, &subject, &sealed)
            .await?;
        // RAM query index write-through — same contract as the create path,
        // version-stamped so out-of-order replays discard by construction.
        let version_col = meta
            .columns
            .iter()
            .find(|c| c.role == Some("version"))
            .map(|c| c.name.as_str());
        let stamped = version_col.and_then(|vc| raw.get(vc));
        let stamped_i64 = stamped.and_then(|v| match v {
            Value::BigInt(b) => i64::try_from(b).ok(),
            Value::Number(n) => Some(*n as i64),
            _ => None,
        });
        let plaintext: Vec<(String, Value)> = secured_names
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    remaining_obj
                        .get(name.as_str())
                        .cloned()
                        .unwrap_or(Value::Null),
                )
            })
            .collect();
        crate::ram_index::ram_index_write_through(
            &meta.schema,
            &meta.table,
            &subject,
            &plaintext,
            stamped_i64,
        );
        fle_sealed = Some(sealed);
    }

    let mut merged = old.clone().unwrap_or_default();
    for c in &meta.columns {
        if let Some(v) = raw.get(&c.name) {
            merged.insert(&c.name, v.clone());
        }
    }
    let forced: Vec<&str> = ["updated_at", "updated_by"]
        .into_iter()
        .filter(|r| meta.col(r).is_some())
        .collect();
    let mut delta = calculate_delta_with_forced(&old.unwrap_or_default(), &merged, &forced);
    // FLE (piece 7 ratified): secured changes surface in the audit as
    // ciphertext→ciphertext — the change is evidence, plaintext never.
    if let Some(sealed) = &fle_sealed {
        for (name, cipher) in sealed {
            let wire_new = match cipher {
                Some(c) => Value::string(c.clone()),
                None => Value::Null,
            };
            let old_cipher = fle_old_ciphers
                .iter()
                .find(|(n, _)| n == name)
                .and_then(|(_, v)| v.clone());
            let mut entry = primebrick_core::OrderedObject::new();
            if let Some(oc) = old_cipher {
                entry.insert("old", Value::string(oc));
            }
            entry.insert("new", wire_new);
            delta.insert(name, Value::Object(entry));
        }
    }
    apply_write_only_audit_delta(meta, &mut delta, &user_fields);
    let entity_id = raw.get("id").cloned().or_else(|| merged.get("id").cloned());
    let entity_uuid = match raw.get("uuid") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    write_audit_row(
        conn,
        meta,
        entity_id.as_ref(),
        &entity_uuid,
        "UPDATE",
        actor,
        raw.get("version").unwrap_or(&Value::Number(1.0)),
        &delta,
    )
    .await?;
    Ok(shape_result(meta, &raw))
}

pub async fn execute_soft_write(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
    restoring: bool,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let opname = if restoring { "restore" } else { "delete" };
    let action = if restoring { "RESTORE" } else { "SOFT_DELETE" };
    let expected_version = extract_version(meta, payload)?;
    let uuid_value = payload.get("uuid").cloned().unwrap_or(Value::Null);

    let old = preselect(conn, meta, &uuid_value).await?;

    let vals: Vec<Box<dyn ToSql + Sync + Send>> = vec![
        Box::new(Some(actor.to_string())), // $1 deleted_by
        Box::new(Some(actor.to_string())), // $2 updated_by
        bind_typed(&uuid_value, "uuid").map_err(dal_plain)?, // $3
        bind_typed(expected_version.as_ref().unwrap_or(&Value::Null), "int4").map_err(dal_plain)?, // $4
    ];

    let delete_set = if restoring {
        "\"deleted_at\" = NULL, \"deleted_by\" = NULL"
    } else {
        "\"deleted_at\" = clock_timestamp(), \"deleted_by\" = $1"
    };
    // write-only columns never ride the RETURNING — write-never-read means
    // the echo cannot carry them, and the row-derived audit delta is base
    // truth only (the fact-of-change entries are re-added bare downstream).
    let returning_cols: Vec<&str> = meta
        .columns
        .iter()
        .filter(|c| c.write_mode != Some("only") && !c.field_secured)
        .map(|c| c.name.as_str())
        .collect();
    let returning = returning_cols
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let sql = format!(
        "WITH matched AS (\n  SELECT * FROM {} WHERE \"uuid\" = $3\n),\nguard AS (\n  SELECT public.pg_raise(\n    'ERR10',\n    '{opname}: identity match resolved to multiple rows',\n    jsonb_build_object(\n      'table', '\"{}\".\"{}\"',\n      'match', jsonb_build_object('uuid', $3::text)\n    )::text\n  ) AS _raised\n  WHERE (SELECT count(*) FROM matched) > 1\n),\nw AS (\n  UPDATE {} SET {delete_set}, \"updated_at\" = clock_timestamp(), \"updated_by\" = $2, \"version\" = \"version\" + 1 WHERE \"uuid\" = $3 AND \"version\" = $4\n    AND NOT EXISTS (SELECT 1 FROM guard)\n  RETURNING {returning}\n)\nSELECT * FROM w",
        meta.qualified(),
        meta.schema,
        meta.table,
        meta.qualified(),
    );

    // typed preparation: in the restore shape $1 (the deleted_by actor) is
    // never referenced by the SQL text — PG inference cannot type an
    // unreferenced param (42P18). The psycopg seam dropped it silently via
    // positional rebinding; tokio-postgres declares every param, so the
    // types are pinned explicitly — the reference SQL text never changes.
    let stmt = conn
        .prepare_typed(&sql, &[Type::TEXT, Type::TEXT, Type::UUID, Type::INT4])
        .await
        .map_err(pg_bare)?;
    let refs = param_refs(&vals);
    let rows = conn.query(&stmt, &refs).await.map_err(pg_bare)?;
    if rows.is_empty() {
        disambiguate_zero_rows(
            conn,
            meta,
            &[("uuid".to_string(), uuid_value.clone(), "uuid".to_string())],
            expected_version.as_ref().unwrap(),
        )
        .await?;
        unreachable!("disambiguation always errors");
    }
    let raw = decode_row(&rows[0]).map_err(dal_plain)?;

    let mut merged = old.clone().unwrap_or_default();
    for c in &meta.columns {
        if let Some(v) = raw.get(&c.name) {
            merged.insert(&c.name, v.clone());
        }
    }
    let forced: Vec<&str> = ["updated_at", "updated_by"]
        .into_iter()
        .filter(|r| meta.col(r).is_some())
        .collect();
    let delta = calculate_delta_with_forced(&old.unwrap_or_default(), &merged, &forced);
    let entity_id = raw.get("id").cloned().or_else(|| merged.get("id").cloned());
    let entity_uuid = match raw.get("uuid") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    write_audit_row(
        conn,
        meta,
        entity_id.as_ref(),
        &entity_uuid,
        action,
        actor,
        raw.get("version").unwrap_or(&Value::Number(1.0)),
        &delta,
    )
    .await?;
    Ok(shape_result(meta, &raw))
}

pub async fn execute_delete(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
) -> Result<primebrick_core::OrderedObject, DalError> {
    execute_soft_write(conn, meta, payload, actor, false).await
}

pub async fn execute_restore(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
) -> Result<primebrick_core::OrderedObject, DalError> {
    execute_soft_write(conn, meta, payload, actor, true).await
}

// ─── the read operations ────────────────────────────────────────────────────
// Behavioral mirror of the reference read-path (transcribed from the python
// port): scoping, hydration, error vocabulary, projection shape. Byte-exactness
// of SELECT text is the sqlgen surface's contract, never this one's.

fn uuid_v7_shaped(text: &str) -> bool {
    // ^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ case-insensitive
    let b = text.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            14 => {
                if c != b'7' {
                    return false;
                }
            }
            19 => {
                if !matches!(c, b'8' | b'9' | b'a' | b'b' | b'A' | b'B') {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// FLE ext join alias — mirror of query-builder.ts renderProjection: the
/// base table physically cannot carry secured columns, rows come back
/// ciphertext-shaped and the entity-service edge opens them.
pub const FLE_ALIAS: &str = "__fle";

fn select_list(meta: &WriteEntityMeta) -> String {
    meta.columns
        .iter()
        .map(|c| {
            if c.field_secured {
                format!("{}.\"{}\" AS \"{}\"", FLE_ALIAS, c.name, c.name)
            } else {
                format!("{}.\"{}\" AS \"{}\"", meta.qualified(), c.name, c.name)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The census-driven ext join (mirror of query-builder.ts fleJoin): only
/// when the entity declares secured columns — cost-isolation by construction.
fn fle_ext_join(meta: &WriteEntityMeta) -> Option<String> {
    if !meta.columns.iter().any(|c| c.field_secured) {
        return None;
    }
    let ext_qualified = format!("\"{}\".\"{}_pii\"", meta.schema, meta.table);
    Some(format!(
        "LEFT JOIN {ext_qualified} {} ON {}.\"entity_uuid\" = {}.\"uuid\"",
        FLE_ALIAS,
        FLE_ALIAS,
        meta.qualified()
    ))
}

/// deletedRecords scoping — EXCLUDED default (IS NULL), ONLY (IS NOT NULL),
/// INCLUDED no constraint; absent deleted_at column → no scoping at all.
fn deleted_scope(meta: &WriteEntityMeta, mode: Option<&str>) -> Option<String> {
    let col = meta.col("deleted_at")?;
    let q = format!("{}.\"{}\"", meta.qualified(), col.name);
    match mode {
        Some("ONLY") => Some(format!("{q} IS NOT NULL")),
        None | Some("EXCLUDED") => Some(format!("{q} IS NULL")),
        _ => None, // INCLUDED
    }
}

pub struct ReadFilter {
    pub field: String,
    pub op: String,
    pub value: Value,
    pub operand: String,
}

pub struct ReadSort {
    pub field: String,
    pub dir: String,
}

/// Serializable descriptor chain → WHERE fragment. The operand of each filter
/// prefixes ITS OWN fragment (first carries none) — exactly the reference
/// chaining rule.
fn render_filters(
    meta: &WriteEntityMeta,
    filters: &[ReadFilter],
    vals: &mut Vec<Box<dyn ToSql + Sync + Send>>,
) -> Result<Option<String>, DalError> {
    if filters.is_empty() {
        return Ok(None);
    }
    let mut expr: Option<String> = None;
    for f in filters {
        let Some(col) = meta.by_name(&f.field) else {
            return Err(validation_error(format!(
                "unknown filter column/property {}",
                f.field
            )));
        };
        vals.push(bind_typed(&f.value, &col.pg_type).map_err(dal_plain)?);
        let frag = format!(
            "{}.\"{}\" {} ${}",
            meta.qualified(),
            col.name,
            f.op,
            vals.len()
        );
        let operand = if f.operand.is_empty() {
            "AND"
        } else {
            f.operand.as_str()
        };
        expr = Some(match expr {
            None => frag,
            Some(prev) => format!("{prev} {operand} {frag}"),
        });
    }
    Ok(expr)
}

fn render_sorting(
    meta: &WriteEntityMeta,
    sorting: &[ReadSort],
) -> Result<Option<String>, DalError> {
    if sorting.is_empty() {
        return Ok(None);
    }
    let mut parts = Vec::new();
    for srt in sorting {
        let Some(col) = meta.by_name(&srt.field) else {
            return Err(validation_error(format!(
                "unknown sort column/property {}",
                srt.field
            )));
        };
        parts.push(format!("{}.\"{}\" {}", meta.qualified(), col.name, srt.dir));
    }
    Ok(Some(parts.join(", ")))
}

#[allow(clippy::too_many_arguments)] // the parameter list IS the reference signature
fn build_read_select(
    meta: &WriteEntityMeta,
    filters: &[ReadFilter],
    sorting: &[ReadSort],
    deleted_records: Option<&str>,
    limit: Option<i64>,
    offset: Option<i64>,
    include_total_window: bool,
    exists: bool,
) -> Result<(String, Vec<Box<dyn ToSql + Sync + Send>>), DalError> {
    let mut vals: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();
    let mut where_parts: Vec<String> = Vec::new();
    if let Some(scope) = deleted_scope(meta, deleted_records) {
        where_parts.push(scope);
    }
    if let Some(frag) = render_filters(meta, filters, &mut vals)? {
        where_parts.push(frag);
    }
    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_parts.join(" AND "))
    };
    if exists {
        let inner = format!("SELECT 1 FROM {}{where_sql}", meta.qualified());
        return Ok((format!("SELECT EXISTS({inner}) AS \"exists\""), vals));
    }
    let mut projection = select_list(meta);
    if include_total_window {
        projection.push_str(", COUNT(*) OVER() AS \"_total_records\"");
    }
    // FLE read composition: the ext join rides BETWEEN the base table and
    // the WHERE — one join per select, zero cost for unsecured entities.
    let join_sql = fle_ext_join(meta)
        .map(|j| format!(" {j}"))
        .unwrap_or_default();
    let mut sql = format!(
        "SELECT {projection} FROM {}{join_sql}{where_sql}",
        meta.qualified()
    );
    if let Some(order) = render_sorting(meta, sorting)? {
        sql.push_str(&format!(" ORDER BY {order}"));
    }
    if let Some(l) = limit {
        sql.push_str(&format!(" LIMIT {l}"));
    }
    if let Some(o) = offset {
        sql.push_str(&format!(" OFFSET {o}"));
    }
    Ok((sql, vals))
}

/// Full-row projection in select-list order, surrogate id INCLUDED — reads
/// return complete rows. In the Rust port the decode layer already carries
/// the hydration truth (uuid→string, date→ISO, jsonb→parsed), so hydration
/// is the identity ordering pass — unknown keys pass through unchanged
/// (window totals carry no entity-column contract) — the reference rule.
fn hydrate_row(
    meta: &WriteEntityMeta,
    raw_row: &primebrick_core::OrderedObject,
) -> primebrick_core::OrderedObject {
    let _ = meta;
    let mut out = primebrick_core::OrderedObject::new();
    for (name, value) in raw_row.iter() {
        out.insert(name, value.clone());
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn select_rows(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    filters: &[ReadFilter],
    sorting: &[ReadSort],
    deleted_records: Option<&str>,
    limit: Option<i64>,
    offset: Option<i64>,
    include_total_window: bool,
) -> Result<Vec<primebrick_core::OrderedObject>, DalError> {
    let (sql, vals) = build_read_select(
        meta,
        filters,
        sorting,
        deleted_records,
        limit,
        offset,
        include_total_window,
        false,
    )?;
    let refs = param_refs(&vals);
    let rows = conn.query(&sql, &refs).await.map_err(pg_bare)?;
    let mut out = Vec::new();
    for row in &rows {
        let raw = decode_row(row).map_err(dal_plain)?;
        out.push(hydrate_row(meta, &raw));
    }
    Ok(out)
}

/// Oblivion target — one row of one secured entity: schema+table+uuid.
/// The primitive is target-set-agnostic: the DOMAIN op resolves the
/// ownership chain, this layer only executes.
pub struct ObliviateTarget {
    pub schema: String,
    pub table: String,
    pub uuid: String,
}

/// Oblivion primitive (piece 9 ratified — crypto-shredding), mirror of the
/// reference `Repository.obliviateRows` (repository.ts:673) through the
/// verified python mirror: the platform provides the batch-destroy
/// primitive; the DOMAIN op owns the transaction boundary. For every
/// target row, two SQL acts on this channel:
///
/// 1. key destruction — indiscriminate per-row shredding: the per-record
///    key dying evaporates every secured value of the row together, by
///    physics. The guard `destroyed_at IS NULL` makes repeat runs no-ops;
///    rows whose key never existed are legitimate no-ops.
/// 2. anonymized_at stamping with the concurrency-coherent version bump —
///    soft-deleted rows are targets like any other: the trash is not
///    oblivion.
///
/// Runs on the caller's channel exactly like the reference: inside a
/// caller-managed transaction the acts join it atomically; on an
/// autocommit channel each statement is its own commit. RAM-index
/// coherence is NOT this layer's concern (the W54 query-plane frontier).
pub async fn obliviate_rows(
    conn: &tokio_postgres::Client,
    targets: &[ObliviateTarget],
) -> Result<(), DalError> {
    for t in targets {
        conn.execute(
            &format!(
                "UPDATE \"{}\".\"crypto_keys\" SET wrapped_dek = NULL, destroyed_at = now() WHERE subject_id = $1 AND destroyed_at IS NULL",
                t.schema
            ),
            &[&t.uuid],
        )
        .await
        .map_err(pg_bare)?;
        // the uuid column types the parameter at prepare time — bind
        // uuid-typed, never text (the driver serializes client-side and a
        // String cannot serialize as uuid; psycopg passes untyped, which is
        // why the reference never names this).
        let uuid_typed = uuid::Uuid::parse_str(&t.uuid).map_err(|e| DalError {
            detail: None,
            js_name: None,
            code: None,
            message: format!("obliviate: target uuid {} is not a uuid: {e}", t.uuid),
        })?;
        conn.execute(
            &format!(
                "UPDATE \"{}\".\"{}\" SET anonymized_at = now(), updated_at = now(), version = version + 1 WHERE uuid = $1",
                t.schema, t.table
            ),
            &[&uuid_typed],
        )
        .await
        .map_err(pg_bare)?;
    }
    Ok(())
}

pub async fn execute_find_by_uuid(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    uuid_value: &str,
    throw_if_not_found: bool,
    deleted_records: Option<&str>,
) -> Result<Option<primebrick_core::OrderedObject>, DalError> {
    if !uuid_v7_shaped(uuid_value) {
        return Err(validation_error(format!(
            "findByUUID on {}: expected a uuid v7 value, got {uuid_value}",
            meta.entity_class
        )));
    }
    let uuid_col = meta.col("uuid").expect("uuid role");
    let filters = vec![ReadFilter {
        field: uuid_col.name.clone(),
        op: "=".to_string(),
        value: Value::string(uuid_value),
        operand: "AND".to_string(),
    }];
    let rows = select_rows(
        conn,
        meta,
        &filters,
        &[],
        deleted_records,
        Some(1),
        None,
        false,
    )
    .await?;
    if rows.is_empty() {
        if throw_if_not_found {
            return Err(not_found_error(format!(
                "No {} found with uuid {uuid_value}",
                meta.table
            )));
        }
        return Ok(None);
    }
    Ok(Some(rows.into_iter().next().unwrap()))
}

pub async fn execute_find_by_id(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    id_value: &Value,
    throw_if_not_found: bool,
    deleted_records: Option<&str>,
) -> Result<Option<primebrick_core::OrderedObject>, DalError> {
    let pk = meta.col("id").expect("id role");
    let filters = vec![ReadFilter {
        field: pk.name.clone(),
        op: "=".to_string(),
        value: id_value.clone(),
        operand: "AND".to_string(),
    }];
    let rows = select_rows(
        conn,
        meta,
        &filters,
        &[],
        deleted_records,
        Some(1),
        None,
        false,
    )
    .await?;
    if rows.is_empty() {
        let id_text = match id_value {
            Value::BigInt(i) => i.to_string(),
            Value::Number(n) => format!("{n}"),
            other => format!("{other:?}"),
        };
        if throw_if_not_found {
            return Err(not_found_error(format!(
                "No {} found with id {id_text}",
                meta.table
            )));
        }
        return Ok(None);
    }
    Ok(Some(rows.into_iter().next().unwrap()))
}

pub async fn execute_find(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    filters: &[ReadFilter],
    sorting: &[ReadSort],
    throw_if_not_found: bool,
    deleted_records: Option<&str>,
) -> Result<Option<primebrick_core::OrderedObject>, DalError> {
    let rows = select_rows(
        conn,
        meta,
        filters,
        sorting,
        deleted_records,
        Some(1),
        None,
        false,
    )
    .await?;
    if rows.is_empty() {
        if throw_if_not_found {
            return Err(not_found_error(format!(
                "No {} found matching filters",
                meta.table
            )));
        }
        return Ok(None);
    }
    Ok(Some(rows.into_iter().next().unwrap()))
}

pub async fn execute_find_all(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    filters: &[ReadFilter],
    sorting: &[ReadSort],
    deleted_records: Option<&str>,
) -> Result<Vec<primebrick_core::OrderedObject>, DalError> {
    select_rows(
        conn,
        meta,
        filters,
        sorting,
        deleted_records,
        None,
        None,
        false,
    )
    .await
}

pub async fn execute_find_by_page(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    page: i64,
    records_per_page: i64,
    filters: &[ReadFilter],
    sorting: &[ReadSort],
    deleted_records: Option<&str>,
) -> Result<(Vec<primebrick_core::OrderedObject>, i64), DalError> {
    if page <= 0 {
        return Err(validation_error(
            "Cannot query with page number lower than 1".to_string(),
        ));
    }
    if records_per_page <= 0 {
        return Err(validation_error(
            "Cannot query with records per page lower than 1".to_string(),
        ));
    }
    let rows = select_rows(
        conn,
        meta,
        filters,
        sorting,
        deleted_records,
        Some(records_per_page),
        Some(records_per_page * (page - 1)),
        true,
    )
    .await?;
    // the window total rides every row as _total_records; rows project without
    // it — OrderedObject has no removal API (generated class, frozen), so the
    // entity row is rebuilt skipping the window key
    let mut total: i64 = 0;
    let mut entities = Vec::new();
    for row in rows {
        let mut entity = primebrick_core::OrderedObject::new();
        for (k, v) in row.iter() {
            if k == "_total_records" {
                total = match v {
                    Value::BigInt(i) => i.to_string().parse().unwrap_or(0),
                    Value::Number(n) => *n as i64,
                    _ => 0,
                };
            } else {
                entity.insert(k, v.clone());
            }
        }
        entities.push(entity);
    }
    Ok((entities, total))
}

pub async fn execute_exists(
    conn: &impl tokio_postgres::GenericClient,
    meta: &WriteEntityMeta,
    filters: &[ReadFilter],
    deleted_records: Option<&str>,
) -> Result<bool, DalError> {
    let (sql, vals) =
        build_read_select(meta, filters, &[], deleted_records, None, None, false, true)?;
    let refs = param_refs(&vals);
    let rows = conn.query(&sql, &refs).await.map_err(pg_bare)?;
    match rows.first() {
        Some(row) => {
            let decoded = decode_row(row).map_err(dal_plain)?;
            Ok(matches!(decoded.get("exists"), Some(Value::Bool(true))))
        }
        None => Ok(false),
    }
}
