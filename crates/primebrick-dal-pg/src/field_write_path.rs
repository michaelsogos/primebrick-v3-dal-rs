//! Field write-path + key-custody port vocabulary — manual mirror-port of
//! the reference crypto/field-write-path.ts and crypto/field-key-custody.ts
//! through the verified python mirror `field_write_path.py` (RS-W53).
//!
//! This module currently carries the error vocabulary — the mechanics of
//! the payload split / sealing / ext-row write land with the L3 executor
//! integration of this same wave. One module because the two reference
//! files are a single contract, exactly like the python placement.
//!
//! Contract (piece 2 fork C ratified):
//! - keys are per-record pure: subject = the row's own uuid; no FK chaining
//!   at write-time, ever;
//! - the key is born lazy at the first secured write of the row and lives
//!   for the row's whole lifetime — an update RE-SEALS WITH THE SAME KEY,
//!   never rotates;
//! - resolution joins the caller's transaction through the provided
//!   executor: key row + base row + ext row commit atomically.

use crate::executor::DalError;

/// The subject's DEK was destroyed (crypto-shredding — piece 9): every
/// ciphertext of the subject is permanently unreadable BY PHYSICS. Read
/// paths absorb this into property absence — erased means the property does
/// not exist on the wire, for anyone: never an error surface, never a
/// sentinel value.
pub fn fle_key_destroyed_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("FleKeyDestroyedError"),
        code: Some("FLE_KEY_DESTROYED"),
        message,
    }
}

/// Structural recognition — the codified shape is the contract, mirroring
/// `is_fle_key_destroyed` (isinstance is unreliable across duplicated module
/// instances in the reference ecosystems; in rust the type is one, but the
/// code check is the contract surface the read path consumes).
pub fn is_fle_key_destroyed(err: &DalError) -> bool {
    err.code == Some("FLE_KEY_DESTROYED")
}

/// The write-path found secured columns but no custody port was injected at
/// bootstrap — fail-closed by construction: sealing is impossible, so the
/// write is impossible.
pub fn fle_custody_not_configured_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("FleCustodyNotConfiguredError"),
        code: Some("FLE_CUSTODY_NOT_CONFIGURED"),
        message,
    }
}

/// The write-path was asked to touch secured columns without the row
/// subject (piece 4 Q4.1 ratified: uuid v7 is the total applicative
/// identity — updates touching secured fields must carry uuid in the
/// payload identity; a constructive error, never a silent pre-read).
pub fn fle_subject_required_error(message: String) -> DalError {
    DalError {
        detail: None,
        js_name: Some("FleSubjectRequiredError"),
        code: Some("FLE_SUBJECT_REQUIRED"),
        message,
    }
}

// ─── the custody port trait (mirror of field-key-custody.ts) ───────────────
//
// Rust-placement note (RS-W53 ledger): the reference seam is a driver-native
// closure channel `(sql, params) -> rows` because one custody implementation
// must ride multiple driver contexts. Rust carries ONE driver and
// tokio-postgres already abstracts the connection contexts natively
// (`GenericClient` covers Client AND Transaction) — the seam's PURPOSE is
// preserved by the language itself, so the port speaks GenericClient
// directly instead of re-materializing the closure indirection. Behavioral
// contract unchanged: every custody read/write rides the caller's
// transaction through the same client the base write uses.

/// The dal-side custody port — any object resolving per-record DEKs. The
/// dal is a leaf and never imports the custody implementation (the shipped
/// MeshDekCustody lives in the sdk, exactly like the reference split).
pub trait FieldKeyCustody: Send + Sync {
    /// Get-or-create the subject's DEK through the caller's connection —
    /// the same client the in-flight write uses, so key row + base row +
    /// ext row commit atomically. Object-safe by construction (boxed
    /// future): the custody port rides service/bootstrap wiring as a
    /// trait object, exactly like the reference duck-typed port. The
    /// client type is concrete because the lane doctrine carries raw
    /// BEGIN/COMMIT statements — the type-level Transaction is never
    /// materialized, so every custody op rides the Client itself.
    fn resolve_dek<'c>(
        &'c self,
        conn: &'c tokio_postgres::Client,
        schema: &'c str,
        subject: &'c str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<u8>, crate::executor::DalError>>
                + Send
                + 'c,
        >,
    >;
}

// ─── the payload split ─────────────────────────────────────────────────────

use primebrick_core::field_crypto::{open_field_value, seal_field_value};
use primebrick_core::{OrderedObject, Value, ext_json_stringify};

use crate::executor::{WriteEntityMeta, validation_error};

/// Partition the write keys: secured columns out of the base funnel.
/// Returns (base_keys, secured) in payload order — values stay in the
/// payload, never copied. The caller passes the already-validated key
/// list — unknown keys never reach here.
pub fn partition_secured_keys(
    meta: &WriteEntityMeta,
    keys: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut base_keys = Vec::new();
    let mut secured = Vec::new();
    for k in keys {
        match meta.by_name(k) {
            Some(col) if col.field_secured => secured.push(k.clone()),
            _ => base_keys.push(k.clone()),
        }
    }
    (base_keys, secured)
}

/// Seal the secured values under the subject's DEK — one resolution per
/// write, one seal per non-null value. Null is clear-value: carried as
/// null, never sealed. Returns column → ciphertext-or-None — the shape the
/// audit delta carries (piece 7: audit porta ciphertext) and the ext row
/// physically stores. Sealing is the SAME operation for both — one seal
/// per value, one iv, zero divergence possible.
pub fn seal_secured_values(
    schema: &str,
    dek: &[u8],
    subject: &str,
    secured: &[String],
    payload: &OrderedObject,
) -> Result<Vec<(String, Option<String>)>, crate::executor::DalError> {
    let _ = schema;
    let mut sealed = Vec::new();
    for name in secured {
        let value = payload.get(name.as_str()).cloned().unwrap_or(Value::Null);
        if matches!(value, Value::Null) {
            sealed.push((name.clone(), None));
            continue;
        }
        // Strings seal raw (v1 format unchanged); numbers/booleans seal as
        // their ext-json serialization — the read path deserializes driven
        // by the column type, never by envelope sniffing. Objects/arrays
        // are not valid secured scalar values — a constructive
        // ValidationError, never a silent coercion.
        let serialized = match &value {
            Value::Str(s) => s.clone(),
            Value::Bool(_) | Value::Number(_) | Value::BigInt(_) => {
                ext_json_stringify(&value, None)
            }
            Value::Decimal(d) => d.to_string(),
            other => {
                return Err(validation_error(format!(
                    "secured column {name}: sealed values are scalars (string/number/boolean) — got {} (never a silent coercion)",
                    match other {
                        Value::Object(_) => "object",
                        Value::Array(_) => "array",
                        Value::Instant(_) => "instant",
                        _ => "non-scalar",
                    }
                )));
            }
        };
        let ciphertext =
            seal_field_value(dek, subject, &serialized).map_err(|e| crate::executor::DalError {
                detail: None,
                js_name: Some(e.class_name()),
                code: None,
                message: e.to_string(),
            })?;
        sealed.push((name.clone(), Some(ciphertext)));
    }
    Ok(sealed)
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Upsert the ext row — `<schema>.<table>_pii (entity_uuid, <cols…>)`.
/// Upsert uniformly: create writes a fresh row, update may touch secured
/// fields of a row whose ext row never existed — one shape, zero branching.
/// Runs on the caller's connection (tx-scoped when the write is).
pub async fn write_ext_row(
    conn: &(impl tokio_postgres::GenericClient + Sync),
    schema: &str,
    table_name: &str,
    subject: &str,
    sealed: &[(String, Option<String>)],
) -> Result<(), crate::executor::DalError> {
    if sealed.is_empty() {
        return Ok(());
    }
    let col_idents = sealed
        .iter()
        .map(|(c, _)| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    // The subject binds UUID-TYPED, never as text: PG types the parameter
    // from the column at prepare time and a text-typed bind fails client-side
    // at serialization (psycopg passes untyped, which is why the reference
    // never names this). Same discipline as the executor's bind_typed.
    let subject_uuid = uuid::Uuid::parse_str(subject).map_err(|e| crate::executor::DalError {
        detail: None,
        js_name: None,
        code: None,
        message: format!("ext row write: subject {subject} is not a uuid: {e}"),
    })?;
    let mut vals: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
    vals.push(Box::new(subject_uuid));
    for (_, v) in sealed {
        vals.push(Box::new(v.clone()));
    }
    let placeholders = (1..=vals.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let update_set = sealed
        .iter()
        .map(|(c, _)| format!("{} = EXCLUDED.{}", quote_ident(c), quote_ident(c)))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "INSERT INTO {}.{} (entity_uuid, {col_idents}) VALUES ({placeholders}) ON CONFLICT (entity_uuid) DO UPDATE SET {update_set}",
        quote_ident(schema),
        quote_ident(&format!("{table_name}_pii")),
    );
    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vals
        .iter()
        .map(|v| v.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
        .collect();
    conn.execute(&sql, &refs)
        .await
        .map_err(|e| crate::executor::DalError {
            detail: None,
            js_name: None,
            code: None,
            message: format!("ext row write for subject {subject} failed: {e}"),
        })?;
    Ok(())
}

/// Read the ext row ciphertexts — the clone re-seal source (piece 4.6):
/// open with the SOURCE subject key, never a ciphertext copy.
pub async fn read_ext_row(
    conn: &(impl tokio_postgres::GenericClient + Sync),
    schema: &str,
    table_name: &str,
    subject: &str,
    secured_names: &[String],
) -> Result<Vec<(String, Option<String>)>, crate::executor::DalError> {
    if secured_names.is_empty() {
        return Ok(Vec::new());
    }
    let col_idents = secured_names
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT {col_idents} FROM {}.{} WHERE entity_uuid = $1::uuid",
        quote_ident(schema),
        quote_ident(&format!("{table_name}_pii")),
    );
    let subject_uuid = uuid::Uuid::parse_str(subject).map_err(|e| crate::executor::DalError {
        detail: None,
        js_name: None,
        code: None,
        message: format!("ext row read: subject {subject} is not a uuid: {e}"),
    })?;
    let rows = conn
        .query(&sql, &[&subject_uuid])
        .await
        .map_err(|e| crate::executor::DalError {
            detail: None,
            js_name: None,
            code: None,
            message: format!("ext row read for subject {subject} failed: {e}"),
        })?;
    let mut out = Vec::new();
    for (i, c) in secured_names.iter().enumerate() {
        let value: Option<String> = rows.first().map(|row| row.get(i)).unwrap_or(None);
        out.push((c.clone(), value));
    }
    Ok(out)
}

/// Open a ciphertext map back to plaintext — clone-source decoding. Null
/// stays null (clear-value); ciphertext opens under the source DEK.
pub fn open_sealed_values(
    dek: &[u8],
    by_name: &[(String, Option<String>)],
) -> Result<Vec<(String, Option<String>)>, crate::executor::DalError> {
    let mut out = Vec::new();
    for (name, value) in by_name {
        let opened =
            match value {
                None => None,
                Some(ciphertext) => Some(open_field_value(dek, ciphertext).map_err(|e| {
                    crate::executor::DalError {
                        detail: None,
                        js_name: Some(e.class_name()),
                        code: None,
                        message: e.to_string(),
                    }
                })?),
            };
        out.push((name.clone(), opened));
    }
    Ok(out)
}
