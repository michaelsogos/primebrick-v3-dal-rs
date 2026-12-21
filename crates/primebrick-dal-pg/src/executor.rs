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
}

impl std::fmt::Display for DalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for DalError {}

pub fn validation_error(message: String) -> DalError {
    DalError {
        js_name: Some("ValidationError"),
        code: Some("VALIDATION"),
        message,
    }
}

pub fn missing_version_error(message: String) -> DalError {
    DalError {
        js_name: Some("MissingVersionError"),
        code: Some("ERR02"),
        message,
    }
}

pub fn record_vanished_error(message: String) -> DalError {
    DalError {
        js_name: Some("RecordVanishedError"),
        code: Some("ERR03"),
        message,
    }
}

pub fn not_found_error(message: String) -> DalError {
    DalError {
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
}

#[derive(Debug)]
pub struct WriteEntityMeta {
    pub entity_class: String,
    pub table: String,
    pub schema: String,
    pub columns: Vec<WriteColumn>,
    pub domain_order: Vec<String>,
    pub audit_trail: bool,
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
    let own: Vec<_> = meta
        .columns
        .iter()
        .filter(|c| c.audit.is_none() && c.deletable.is_none())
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
    for c in own.into_iter().chain(audit).chain(deletable) {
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
        columns.push(WriteColumn {
            name: c.name.to_string(),
            pg_type,
            role,
            unique: c.unique,
            key: c.key,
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
pub fn bind_typed(value: &Value, pg_type: &str) -> Result<Box<dyn ToSql + Sync>, String> {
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

fn param_refs(params: &[Box<dyn ToSql + Sync>]) -> Vec<&(dyn ToSql + Sync)> {
    params
        .iter()
        .map(|b| b.as_ref() as &(dyn ToSql + Sync))
        .collect()
}

// ─── audit write ────────────────────────────────────────────────────────────

/// Textual actors carry themselves; uuid-shaped actors resolve to NULL in v1
/// (the profile-resolution path is a ledgered W3+ question).
fn resolve_actor_name(actor: &str) -> Option<String> {
    let uuid_shaped = actor.len() == 36
        && actor.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    if uuid_shaped {
        None
    } else {
        Some(actor.to_string())
    }
}

/// Mirror of makeTableAuditPort: a plain INSERT into `<table>_audit` with
/// changed_at stamped server-side via clock_timestamp(). entity_id is omitted
/// entirely when None. The write is GATED on the entity carrying the trail
/// (meta.audit_trail) — mirror of the reference `@AuditTrail()` gating.
#[allow(clippy::too_many_arguments)] // the parameter list IS the reference signature — bundling would invent structure
pub async fn write_audit_row(
    conn: &tokio_postgres::Client,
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
    let mut vals: Vec<Box<dyn ToSql + Sync>> = Vec::new();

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
    vals.push(Box::new(resolve_actor_name(changed_by)));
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
        js_name: None,
        code: None,
        message: crate::migrations::engine::bare_server_message(&e),
    })?;
    Ok(())
}

fn dal_plain(message: String) -> DalError {
    DalError {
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

pub async fn execute_add(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let keys: Vec<String> = payload
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| meta.by_name(k).is_none() || meta.by_name(k).unwrap().role != Some("id"))
        .collect();

    if keys.is_empty() {
        return Err(validation_error(
            "add: no columns to insert (all undefined?)".to_string(),
        ));
    }

    let mut cols_sql: Vec<String> = Vec::new();
    let mut params_sql: Vec<String> = Vec::new();
    let mut vals: Vec<Box<dyn ToSql + Sync>> = Vec::new();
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

    let returning_cols: Vec<&str> = meta.columns.iter().map(|c| c.name.as_str()).collect();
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

    let entity_id = raw.get("id").cloned();
    let entity_uuid = match raw.get("uuid") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let row_for_delta = full_row(meta, &raw);
    let delta = calculate_delta(&primebrick_core::OrderedObject::new(), &row_for_delta);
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
    let mut vals: Vec<Box<dyn ToSql + Sync>> = Vec::new();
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
            let one: Vec<Box<dyn ToSql + Sync>> = vec![bind_typed(v, ty).map_err(dal_plain)?];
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

pub async fn execute_update(
    conn: &tokio_postgres::Client,
    meta: &WriteEntityMeta,
    payload: &primebrick_core::OrderedObject,
    actor: &str,
) -> Result<primebrick_core::OrderedObject, DalError> {
    let expected_version = extract_version(meta, payload)?;
    let uuid_value = payload.get("uuid").cloned().unwrap_or(Value::Null);

    let remaining: Vec<(String, Value)> = payload
        .iter()
        .filter(|(k, _)| *k != "uuid" && *k != "version")
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let user_fields: Vec<String> = meta
        .domain_order
        .iter()
        .filter(|k| remaining.iter().any(|(rk, _)| rk.as_str() == k.as_str()))
        .cloned()
        .collect();
    if user_fields.is_empty() {
        return Err(validation_error("update: no fields to update".to_string()));
    }

    let old = preselect(conn, meta, &uuid_value).await?;

    let mut vals: Vec<Box<dyn ToSql + Sync>> = Vec::new();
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

    let returning_cols: Vec<&str> = meta.columns.iter().map(|c| c.name.as_str()).collect();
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

    let vals: Vec<Box<dyn ToSql + Sync>> = vec![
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
    let returning_cols: Vec<&str> = meta.columns.iter().map(|c| c.name.as_str()).collect();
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
