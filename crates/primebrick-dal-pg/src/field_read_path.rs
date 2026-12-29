//! FLE read-path helpers — the decrypt edge, rust mirror of
//! dal-v3/src/crypto/field-read-path.ts through the verified python mirror
//! (W-FLE.4, RS-W53).
//!
//! Repository reads return ciphertext-shaped rows always; the transition to
//! plaintext happens ONCE, transparently, role-independent, at the
//! entity-service edge — structurally after the cache boundary. Display
//! decrypt is page-bounded by platform design (single-record or paged
//! reads).

use primebrick_core::field_crypto::open_field_value;
use primebrick_core::{OrderedObject, Value, ext_json_parse};

use crate::field_write_path::{FieldKeyCustody, fle_custody_not_configured_error};

pub const ENC_PREFIX: &str = "enc:v1:";

/// Whether a hydrated row carries any ciphertext-shaped secured value.
pub fn row_carries_ciphertext(row: &OrderedObject, secured_prop_keys: &[String]) -> bool {
    secured_prop_keys
        .iter()
        .any(|k| matches!(row.get(k.as_str()), Some(Value::Str(s)) if s.starts_with(ENC_PREFIX)))
}

fn is_destroyed(err: &crate::executor::DalError) -> bool {
    err.js_name == Some("FleKeyDestroyedError")
}

/// Open every ciphertext secured value in place. Null stays null (clear
/// state, never sealed-null); non-ciphertext values pass through untouched
/// (legacy/migration shapes are a data concern, never re-sealed here).
/// Fail-closed: ciphertext present without a custody port throws —
/// ciphertext must NEVER travel further down the wire pipeline.
///
/// Mirror notes:
/// - the subject is the row's uuid — the per-record key identity;
/// - a destroyed key renders the secured properties ABSENT (erasure by
///   physics): not null, not sentinel — the keys leave the row entirely
///   and the row survives as a business shell.
pub async fn open_rows_secured_in_place(
    schema: &str,
    rows: &mut [OrderedObject],
    secured_prop_keys: &[String],
    custody: Option<&dyn FieldKeyCustody>,
    conn: &tokio_postgres::Client,
) -> Result<(), crate::executor::DalError> {
    if rows.is_empty() || secured_prop_keys.is_empty() {
        return Ok(());
    }
    for row in rows.iter_mut() {
        if !row_carries_ciphertext(row, secured_prop_keys) {
            continue;
        }
        let Some(custody) = custody else {
            return Err(fle_custody_not_configured_error(
                "read-path decrypt requires a custody port — ciphertext must never leave the pipeline unopened"
                    .to_string(),
            ));
        };
        let subject = match row.get("uuid") {
            Some(Value::Str(s)) if !s.is_empty() => s.clone(),
            _ => continue,
        };
        let dek = match custody.resolve_dek(conn, schema, &subject).await {
            Ok(dek) => dek,
            Err(err) if is_destroyed(&err) => {
                // erased = absence by physics: the subject's key is destroyed,
                // so the secured properties do not exist — not null, not
                // masked, not sentinel — ABSENT, for every viewer including
                // full-grant. OrderedObject carries no remove (generated
                // type, never hand-edited): the row is rebuilt skipping the
                // secured keys — same physics, same order for the survivors.
                let mut rebuilt = OrderedObject::new();
                for (k, v) in row.iter() {
                    if secured_prop_keys.iter().any(|s| s.as_str() == k) {
                        continue;
                    }
                    rebuilt.insert(k, v.clone());
                }
                *row = rebuilt;
                continue;
            }
            Err(err) => return Err(err),
        };
        for k in secured_prop_keys {
            let ciphertext = match row.get(k.as_str()) {
                Some(Value::Str(s)) if s.starts_with(ENC_PREFIX) => s.clone(),
                _ => continue,
            };
            let opened =
                open_field_value(&dek, &ciphertext).map_err(|e| crate::executor::DalError {
                    detail: None,
                    js_name: Some(e.class_name()),
                    code: None,
                    message: e.to_string(),
                })?;
            row.insert(k, Value::string(opened));
        }
    }
    Ok(())
}

/// Numeric/boolean pgType families — the type-driven deserialization
/// contract (piece M5.0): non-string scalars seal as their JSON
/// serialization write-side, so after opening they parse back to their
/// scalar — keyed off the COLUMN TYPE, never the value shape. A text
/// column never parses: a phone number that looks numeric stays a string,
/// always.
pub fn pg_type_is_typed_scalar(pg_type: &str) -> bool {
    matches!(
        pg_type,
        "int2" | "int4" | "float4" | "float8" | "numeric" | "bool" | "boolean"
    )
}

/// Restore typed scalars in place after the decrypt edge — rows already
/// opened by open_rows_secured_in_place. Still-ciphertext values never
/// parse; legacy plaintext shapes that predate the typed contract survive
/// as strings on parse failure.
pub fn deserialize_secured_scalars_in_place(
    rows: &mut [OrderedObject],
    secured_prop_keys: &[String],
    pg_type_of: &dyn Fn(&str) -> Option<&str>,
) {
    for row in rows.iter_mut() {
        for k in secured_prop_keys {
            let v = match row.get(k.as_str()) {
                Some(Value::Str(s)) if !s.starts_with(ENC_PREFIX) => s.clone(),
                _ => continue,
            };
            let Some(pg_type) = pg_type_of(k.as_str()) else {
                continue;
            };
            if !pg_type_is_typed_scalar(pg_type) {
                continue;
            }
            if let Ok(parsed) = ext_json_parse(&v) {
                row.insert(k, parsed);
            }
            // legacy plaintext shape predating the typed contract — leave as-is
        }
    }
}
