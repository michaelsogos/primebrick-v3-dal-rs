//! PG type mapping — the oid/pg_type-directed value shell of the DAL.
//!
//! SHELL-NATIVE by user-ratified doctrine (arch-polyglot-csharp-microservices.md
//! ledger 2026-12-18, inherited by the rust lane): the driver plane lives inside
//! node-pg in the reference world — no TypeScript source exists to convert —
//! and the hydrate/param planes are thin dispatch over JS-runtime behaviors
//! with no convertible shape. The shell is hand-written, oracle-measured by
//! the type-mapping conformance surface (37 golden cases), and transcribed
//! behavior-per-behavior from the ratified cs template
//! (`PrimeBrick.Dal.Pg/TypeMap/TypeMap.cs`) onto the closed rust value model.
//!
//! The four planes:
//! - driver: PG wire text → native values, oid-directed (INT8→bigint,
//!   NUMERIC→verbatim string ALWAYS, timestamptz→UTC instant, naive timestamp
//!   interpreted in the session zone, jsonb with float64 precision loss
//!   pinned honestly, arrays element-wise lossless, unknown oids passthrough);
//! - hydrate: driver value → entity value, pg_type-directed (numeric→Decimal
//!   scale-preserving, vector parse, arrays element-wise);
//! - param: entity value → PG parameter form (Decimal→plain canonical string,
//!   vector literal, jsonb coercion bigint→float64 lossy contractual);
//! - dec: the decimal constructor with the reference fail-closed vocabulary.

use primebrick_core::{OrderedObject, Value, ext_json_parse, ext_json_stringify};
use primebrick_decimal::{BigInt, Decimal, DecimalCode, DecimalError, try_parse};
use time::OffsetDateTime;

use crate::tzif::{ZoneInfo, days_from_civil};

/// Shell error — two honest kinds, mirroring the cs exception taxonomy:
/// `Shell` for malformed wire shapes (the FormatException mirror), `Decimal`
/// carrying the decimal-domain error WITH its identity — the conformance
/// negatives compare the `DecimalError: …` vocabulary, so the type name is
/// contract and must survive the seam.
#[derive(Debug, Clone, PartialEq)]
pub enum TypeMapError {
    Shell(String),
    Decimal(DecimalError),
}

impl std::fmt::Display for TypeMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shell(msg) => write!(f, "TypeMapError: {msg}"),
            Self::Decimal(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TypeMapError {}

impl From<DecimalError> for TypeMapError {
    fn from(e: DecimalError) -> Self {
        Self::Decimal(e)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, TypeMapError> {
    Err(TypeMapError::Shell(msg.into()))
}

fn shell_err(msg: String) -> TypeMapError {
    TypeMapError::Shell(msg)
}

/// Decimal constructor with the reference fail-closed vocabulary: non-finite
/// inputs reject with the exact contractual error text —
/// `Decimal cannot represent non-finite value: "NaN"` — the
/// JSON.stringify-quoted input included verbatim. The wire `d` suffix is
/// stripped before parsing, mirroring the reference coercion.
pub fn dec(input: &str) -> Result<Decimal, DecimalError> {
    let s = input.strip_suffix('d').unwrap_or(input);
    if s == "NaN" || s == "Infinity" || s == "-Infinity" {
        return Err(DecimalError::new(
            DecimalCode::NonFinite,
            format!("Decimal cannot represent non-finite value: \"{s}\""),
        ));
    }
    try_parse(s).map_err(|_| {
        DecimalError::new(
            DecimalCode::InvalidInput,
            format!("Decimal cannot parse value: \"{s}\""),
        )
    })
}

// ─── driver plane: pg wire text → native ────────────────────────────────────

/// PG array literal `{a,b,"c d"}` → vector of element strings, elements
/// converted by `elem`. Minimal honest parser: handles quoting and backslash
/// escapes; the golden exercises the plain forms. NULL elements (unquoted)
/// are preserved as null — the transform is not invoked for SQL NULL,
/// mirroring postgres-array.
fn parse_pg_array(
    text: &str,
    elem: impl Fn(&str) -> Result<Value, TypeMapError>,
) -> Result<Vec<Value>, TypeMapError> {
    if !text.starts_with('{') || !text.ends_with('}') {
        return err(format!("pg array literal must be braced: {text}"));
    }
    let body = &text[1..text.len() - 1];
    let mut result = Vec::new();
    if body.is_empty() {
        return Ok(result);
    }
    let mut items: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut esc = false;
    let mut quoted = false;
    for ch in body.chars() {
        if esc {
            cur.push(ch);
            esc = false;
        } else if ch == '\\' && in_q {
            esc = true;
        } else if ch == '"' {
            in_q = !in_q;
            quoted = true;
        } else if ch == ',' && !in_q {
            items.push((std::mem::take(&mut cur), quoted));
            quoted = false;
        } else {
            cur.push(ch);
        }
    }
    items.push((cur, quoted));
    for (s, q) in items {
        if s == "NULL" && !q {
            result.push(Value::Null);
        } else {
            result.push(elem(&s)?);
        }
    }
    Ok(result)
}

/// Parse `YYYY-MM-DD` plus `HH:MM:SS[.ffffff]` into naive unix seconds
/// (the wall-clock time expressed as if UTC — zone semantics applied by
/// the caller). Fixed-position parsing: PG text output shapes are exact.
fn parse_naive_unix(date: &str, time_part: &str) -> Result<i64, TypeMapError> {
    let num = |s: &str| s.parse::<i64>();
    let y = num(&date[0..4]).map_err(|_| TypeMapError::Shell(format!("bad date year: {date}")))?;
    let m = num(&date[5..7]).map_err(|_| TypeMapError::Shell(format!("bad date month: {date}")))?;
    let d = num(&date[8..10]).map_err(|_| TypeMapError::Shell(format!("bad date day: {date}")))?;
    if time_part.len() < 8 {
        return err(format!("bad time shape: {time_part}"));
    }
    let h =
        num(&time_part[0..2]).map_err(|_| TypeMapError::Shell(format!("bad hour: {time_part}")))?;
    let mi = num(&time_part[3..5])
        .map_err(|_| TypeMapError::Shell(format!("bad minute: {time_part}")))?;
    let sec = num(&time_part[6..8])
        .map_err(|_| TypeMapError::Shell(format!("bad second: {time_part}")))?;
    // fractional seconds truncate to whole seconds here — PG wire µs live
    // below the millisecond resolution the JS reference world carries.
    let days = days_from_civil(y, m as u32, d as u32);
    Ok(days * 86400 + h * 3600 + mi * 60 + sec)
}

/// Split a PG datetime wire text `2025-03-15 10:30:00[.frac][+02[:30]]` into
/// (date, time, optional offset-text). The offset starts at the LAST sign
/// after the date separator — time-of-day carries no signs.
fn split_pg_datetime(wire: &str) -> Result<(&str, &str, Option<&str>), TypeMapError> {
    if wire.len() < 19 || wire.as_bytes()[10] != b' ' {
        return err(format!("datetime wire shape unrecognized: {wire}"));
    }
    let date = &wire[0..10];
    let rest = &wire[11..];
    for (i, b) in rest.bytes().enumerate() {
        if b == b'+' || b == b'-' {
            return Ok((date, &rest[..i], Some(&rest[i..])));
        }
    }
    Ok((date, rest, None))
}

/// Offset text `+02` / `+02:30` / `+0230` / `-05` → seconds east of UTC.
fn parse_offset_seconds(text: &str) -> Result<i64, TypeMapError> {
    let (sign, digits) = match text.as_bytes()[0] {
        b'+' => (1i64, &text[1..]),
        b'-' => (-1i64, &text[1..]),
        _ => return err(format!("offset must be signed: {text}")),
    };
    let digits: String = digits.chars().filter(|c| *c != ':').collect();
    if digits.len() != 2 && digits.len() != 4 {
        return err(format!("offset shape unrecognized: {text}"));
    }
    let hours: i64 = digits[0..2]
        .parse()
        .map_err(|_| TypeMapError::Shell(format!("bad offset hours: {text}")))?;
    let minutes: i64 = if digits.len() == 4 {
        digits[2..4]
            .parse()
            .map_err(|_| TypeMapError::Shell(format!("bad offset minutes: {text}")))?
    } else {
        0
    };
    Ok(sign * (hours * 3600 + minutes * 60))
}

/// timestamptz wire → UTC instant — the wire carries its own offset.
/// Shape: `2025-03-15 10:30:00+02` — space separator, hour-precision
/// offset, optional fractional seconds.
fn parse_timestamptz_wire(wire: &str) -> Result<OffsetDateTime, TypeMapError> {
    let (date, time_part, offset_text) = split_pg_datetime(wire)?;
    let offset_text = match offset_text {
        Some(t) => t,
        None => return err(format!("timestamptz wire carries no offset: {wire}")),
    };
    let naive = parse_naive_unix(date, time_part)?;
    let offset = parse_offset_seconds(offset_text)?;
    let utc_unix = naive - offset;
    OffsetDateTime::from_unix_timestamp(utc_unix)
        .map_err(|_| TypeMapError::Shell(format!("instant out of range: {wire}")))
}

/// naive timestamp wire → UTC instant interpreted in the session zone —
/// the zone file gives the real DST-aware conversion (Europe/Rome pinned
/// by the conformance contract).
fn parse_timestamp_naive_wire(
    wire: &str,
    tz: Option<&str>,
) -> Result<OffsetDateTime, TypeMapError> {
    let (date, time_part, offset_text) = split_pg_datetime(wire)?;
    if offset_text.is_some() {
        return err(format!("naive timestamp wire carries an offset: {wire}"));
    }
    let naive = parse_naive_unix(date, time_part)?;
    let zone = ZoneInfo::load(tz.unwrap_or("Europe/Rome")).map_err(shell_err)?;
    let utc_unix = zone.local_to_utc(naive);
    OffsetDateTime::from_unix_timestamp(utc_unix)
        .map_err(|_| TypeMapError::Shell(format!("instant out of range: {wire}")))
}

/// jsonb/json wire → value tree with pure JS number semantics: EVERY
/// number is float64, precision loss included — the contract pins it
/// honestly. Composition of the fabric codec: ext-json validates strictly
/// and materializes integers as bigint; the coercion walk converts every
/// bigint through f64 — exactly the lossy step JavaScript performs in
/// JSON.parse. PG jsonb wire text never carries duplicate keys (storage
/// dedupes last-wins), so the strict rejection never fires on real output.
fn parse_jsonb_wire(wire: &str) -> Result<Value, TypeMapError> {
    let tree = ext_json_parse(wire)
        .map_err(|e| TypeMapError::Shell(format!("jsonb wire invalid: {e}")))?;
    Ok(coerce_bigints_to_f64(&tree))
}

fn coerce_bigints_to_f64(node: &Value) -> Value {
    match node {
        Value::BigInt(b) => Value::Number(b.to_string().parse::<f64>().unwrap_or(f64::INFINITY)),
        Value::Array(arr) => Value::Array(arr.iter().map(coerce_bigints_to_f64).collect()),
        Value::Object(obj) => {
            let mut out = OrderedObject::new();
            for (k, v) in obj.iter() {
                out.insert(k, coerce_bigints_to_f64(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// bytea hex wire `\x…` → bytes.
fn parse_bytea_wire(wire: &str) -> Result<Vec<u8>, TypeMapError> {
    let hex = match wire.strip_prefix("\\x") {
        Some(h) => h,
        None => {
            return err(format!(
                "bytea wire format not hex-prefixed: {}",
                &wire[..wire.len().min(20)]
            ));
        }
    };
    if hex.len() % 2 != 0 {
        return err(format!("bytea hex odd length: {hex}"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &[hi_c, lo_c] in hex.as_bytes().as_chunks::<2>().0 {
        match ((hi_c as char).to_digit(16), (lo_c as char).to_digit(16)) {
            (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
            _ => return err(format!("bytea hex invalid digit: {hex}")),
        }
    }
    Ok(out)
}

/// oid-directed wire parse — mirrors the ensureTypeParsers contract of the
/// reference `type-parsers.ts`: the oids registered there change shape,
/// everything else is node-pg default (verbatim string / float64 / bool).
pub fn driver_parse(oid: Option<i64>, wire: &str, tz: Option<&str>) -> Result<Value, TypeMapError> {
    match oid {
        // int8 → bigint, arbitrary precision exact
        Some(20) => match BigInt::parse_bytes(wire.as_bytes(), 10) {
            Some(b) => Ok(Value::BigInt(b)),
            None => err(format!("int8 wire not integer digits: {wire}")),
        },
        // int4/int2/float8/float4 → plain number
        Some(23) | Some(21) | Some(701) | Some(700) => wire
            .parse::<f64>()
            .map(Value::Number)
            .map_err(|_| TypeMapError::Shell(format!("numeric wire not a float: {wire}"))),
        // numeric → verbatim string at the driver plane — parsing is the
        // hydration layer's business, precision loss never happens here
        Some(1700) => Ok(Value::string(wire)),
        // boolean
        Some(16) => Ok(Value::Bool(wire == "t")),
        // text / uuid / date / time — verbatim strings
        Some(25) | Some(2950) | Some(1082) | Some(1083) => Ok(Value::string(wire)),
        // timestamptz → UTC instant — the wire carries its offset
        Some(1184) => parse_timestamptz_wire(wire).map(Value::Instant),
        // timestamp naive → interpreted in the session zone
        Some(1114) => parse_timestamp_naive_wire(wire, tz).map(Value::Instant),
        // jsonb/json — JS number semantics, precision loss included
        Some(3802) | Some(114) => parse_jsonb_wire(wire),
        // bytea hex format
        Some(17) => parse_bytea_wire(wire).map(Value::Bytes),
        // text[] — verbatim string elements
        Some(1009) => parse_pg_array(wire, |s| Ok(Value::string(s))).map(Value::Array),
        // int8[] → bigint elements
        Some(1016) => parse_pg_array(wire, |s| match BigInt::parse_bytes(s.as_bytes(), 10) {
            Some(b) => Ok(Value::BigInt(b)),
            None => err(format!("int8 array element not integer digits: {s}")),
        })
        .map(Value::Array),
        // numeric[] → verbatim string elements — same plane doctrine
        Some(1231) => parse_pg_array(wire, |s| Ok(Value::string(s))).map(Value::Array),
        // unknown oid (extension types — pgvector included): verbatim string
        _ => Ok(Value::string(wire)),
    }
}

// ─── hydrate plane: driver value → entity value, pg_type-directed ───────────

/// Vector text `[1.5,2.5]` → f64 elements. pgvector text output shape is
/// exact: bracketed comma-separated JS-number rendering.
fn parse_vector_text(text: &str) -> Result<Vec<f64>, TypeMapError> {
    if !text.starts_with('[') || !text.ends_with(']') {
        return err(format!("vector text must be bracketed: {text}"));
    }
    let body = &text[1..text.len() - 1];
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in body.split(',') {
        out.push(
            part.parse::<f64>()
                .map_err(|_| TypeMapError::Shell(format!("vector element not a float: {part}")))?,
        );
    }
    Ok(out)
}

/// ISO-8601 instant text in the JS shapes (`…Z` or `…±hh:mm`, optional
/// fractional seconds) → UTC OffsetDateTime. Hand-parsed fixed positions —
/// the fabric carries the toISOString shape exactly.
pub fn parse_iso_instant(text: &str) -> Result<OffsetDateTime, TypeMapError> {
    if text.len() < 20 || text.as_bytes()[10] != b'T' {
        return err(format!("ISO instant shape unrecognized: {text}"));
    }
    let date = &text[0..10];
    let rest = &text[11..];
    if let Some(stripped) = rest.strip_suffix('Z') {
        let naive = parse_naive_unix(date, stripped)?;
        return OffsetDateTime::from_unix_timestamp(naive)
            .map_err(|_| TypeMapError::Shell(format!("instant out of range: {text}")));
    }
    for (i, b) in rest.bytes().enumerate() {
        if (b == b'+' || b == b'-') && i >= 8 {
            let naive = parse_naive_unix(date, &rest[..i])?;
            let offset = parse_offset_seconds(&rest[i..])?;
            return OffsetDateTime::from_unix_timestamp(naive - offset)
                .map_err(|_| TypeMapError::Shell(format!("instant out of range: {text}")));
        }
    }
    err(format!("ISO instant carries no zone: {text}"))
}

/// Normalise a driver value into the entity-side type, pg_type-directed.
pub fn hydrate(pg_type: &str, value: &Value) -> Result<Value, TypeMapError> {
    if matches!(value, Value::Null) {
        return Ok(Value::Null);
    }
    match pg_type.to_lowercase().as_str() {
        "numeric" | "decimal" => match value {
            Value::Decimal(_) => Ok(value.clone()),
            Value::Str(s) => Ok(Value::Decimal(dec(s)?)),
            other => Ok(Value::Decimal(dec(&render_scalar(other))?)),
        },
        "bigint[]" | "int8[]" => match value {
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(to_bigint_value(item)?);
                }
                Ok(Value::Array(out))
            }
            other => Ok(other.clone()),
        },
        "numeric[]" | "decimal[]" => match value {
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(match item {
                        Value::Null => Value::Null,
                        Value::Decimal(_) => item.clone(),
                        Value::Str(s) => dec(s).map(Value::Decimal)?,
                        other => dec(&render_scalar(other)).map(Value::Decimal)?,
                    });
                }
                Ok(Value::Array(out))
            }
            other => Ok(other.clone()),
        },
        "timestamptz" | "timestamp" => match value {
            Value::Instant(_) => Ok(value.clone()),
            Value::Str(s) => parse_iso_instant(s).map(Value::Instant),
            other => Ok(other.clone()),
        },
        "vector" => match value {
            Value::Vector(_) => Ok(value.clone()),
            Value::Str(s) => parse_vector_text(s).map(Value::Vector),
            other => Ok(other.clone()),
        },
        _ => Ok(value.clone()),
    }
}

fn render_scalar(value: &Value) -> String {
    match value {
        Value::Str(s) => s.clone(),
        Value::BigInt(b) => b.to_string(),
        Value::Number(n) => ext_json_stringify(&Value::Number(*n), None),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn to_bigint_value(value: &Value) -> Result<Value, TypeMapError> {
    match value {
        Value::Null => Ok(Value::Null),
        Value::BigInt(_) => Ok(value.clone()),
        Value::Number(n) => {
            if n.fract() != 0.0 || !n.is_finite() {
                return err(format!("cannot hydrate non-integer number to bigint: {n}"));
            }
            Ok(Value::BigInt(BigInt::from(*n as i64)))
        }
        Value::Str(s) => match BigInt::parse_bytes(s.as_bytes(), 10) {
            Some(b) => Ok(Value::BigInt(b)),
            None => err(format!("cannot hydrate non-integer string to bigint: {s}")),
        },
        other => err(format!(
            "cannot hydrate value kind to bigint: {}",
            kind_name(other)
        )),
    }
}

fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::BigInt(_) => "bigint",
        Value::Str(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Decimal(_) => "decimal",
        Value::Instant(_) => "instant",
        Value::Bytes(_) => "bytes",
        Value::Vector(_) => "vector",
    }
}

// ─── param plane: entity value → pg parameter form ──────────────────────────

/// Convert an entity value into its pg parameter form. Decimal params travel
/// as plain canonical strings (never exponent shapes — PG numeric accepts
/// the canonical form exactly), vectors as their text literal, jsonb trees
/// as compact JSON with every bigint/decimal coerced through float64 — the
/// precision loss the contract pins, never hidden.
pub fn to_param(pg_type: &str, value: &Value) -> Result<Value, TypeMapError> {
    if matches!(value, Value::Null) {
        return Ok(Value::Null);
    }
    match pg_type.to_lowercase().as_str() {
        "numeric" | "decimal" => match value {
            Value::Decimal(d) => Ok(Value::string(primebrick_decimal::to_pg(d))),
            other => Ok(other.clone()),
        },
        "numeric[]" | "decimal[]" => match value {
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(match item {
                        Value::Decimal(d) => Value::string(primebrick_decimal::to_pg(d)),
                        other => other.clone(),
                    });
                }
                Ok(Value::Array(out))
            }
            other => Ok(other.clone()),
        },
        "vector" => match value {
            Value::Vector(v) => {
                // the vector literal IS the compact JSON array of its
                // elements — the fabric serializer renders f64 with exact
                // JS String() semantics, so [1.5,2.5] byte-for-byte.
                let arr = Value::Array(v.iter().map(|x| Value::Number(*x)).collect());
                Ok(Value::string(ext_json_stringify(&arr, None)))
            }
            other => Ok(other.clone()),
        },
        "jsonb" | "json" => {
            let coerced = jsonb_coerce(value);
            Ok(Value::string(ext_json_stringify(&coerced, None)))
        }
        _ => Ok(value.clone()),
    }
}

/// jsonb param coercion — walk the tree converting every bigint and decimal
/// through float64. The precision loss is contractual (golden
/// `param/jsonb-bigint-coercion`), implemented here at the seam, never hidden.
fn jsonb_coerce(node: &Value) -> Value {
    match node {
        Value::BigInt(b) => Value::Number(b.to_string().parse::<f64>().unwrap_or(f64::INFINITY)),
        Value::Decimal(d) => Value::Number(d.to_string().parse::<f64>().unwrap_or(f64::INFINITY)),
        Value::Array(arr) => Value::Array(arr.iter().map(jsonb_coerce).collect()),
        Value::Object(obj) => {
            let mut out = OrderedObject::new();
            for (k, v) in obj.iter() {
                out.insert(k, jsonb_coerce(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}
