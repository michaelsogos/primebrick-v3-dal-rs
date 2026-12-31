//! meta_merge.rs — the Rust port of `withColumnConstraints`
//! (primebrick-dal-v3 src/meta/column-constraints.ts), transcribed through
//! the python mirror (primebrick-v3-dal-py meta_merge.py, byte-measured by
//! the entity-meta-merge surface family). The wire meta is a MERGE —
//! authored UX fragment + entity-class facts.
//!
//! BYTE-CRITICAL object semantics: insertion order is contract (the harness
//! deep-equal is order-sensitive). Every construction below follows the
//! reference spread order literally — overwriting an existing key preserves
//! its position (the OrderedObject upsert IS the JavaScript object mutation
//! semantics). The reference carries `undefined`-valued keys that the wire
//! projection strips; the Rust port never inserts them — order-equivalent
//! by construction, verified column-by-column against the golden.

use primebrick_core::{OrderedObject, Value};

use crate::executor::DalError;
use crate::meta::{ColumnMeta, EntityMeta};
use crate::meta_derivation::sequence_bound_uuid;

/// Props the entity class owns — authored restatement is drift (throws).
const DERIVED_PROPS: [&str; 3] = ["nullable", "max_length", "pg_type"];

/// Query flags a virtual column can never enable.
const QUERY_FLAGS: [&str; 3] = ["sortable", "filterable", "searchable"];

/// Audit order bands — the record-sheet accordion sequence
/// (column-constraints.ts:1330).
const AUDIT_ORDER_BASE: i64 = 2000;

fn standard_audit_rank(key: &str) -> Option<i64> {
    match key {
        "created_by" => Some(100),
        "created_at" => Some(110),
        "updated_by" => Some(120),
        "updated_at" => Some(130),
        "deleted_by" => Some(140),
        "deleted_at" => Some(150),
        "cloned_from" => Some(160),
        "cloned_at" => Some(170),
        "cloned_by" => Some(180),
        "version" => Some(900),
        _ => None,
    }
}

/// System physical fields whose label is entity-independent.
const COMMON_SYSTEM_FIELD_KEYS: [&str; 12] = [
    "id",
    "uuid",
    "version",
    "created_at",
    "created_by",
    "updated_at",
    "updated_by",
    "deleted_at",
    "deleted_by",
    "cloned_from",
    "cloned_at",
    "cloned_by",
];

/// core TEXTLIKE_PG_TYPES (columns.ts:207) — the meta derivation vocabulary.
const TEXTLIKE_PG_TYPES: [&str; 8] = [
    "character varying",
    "varchar",
    "character",
    "char",
    "text",
    "citext",
    "name",
    "uuid",
];

fn merge_error(cls: &str, message: String) -> DalError {
    // The reference throws plain `new Error(...)` untyped — the class name
    // IS the wire name, no code (dal-py errors.py L41-45).
    DalError {
        detail: None,
        js_name: Some("Error"),
        code: None,
        message: format!("withColumnConstraints[{cls}]: {message}"),
    }
}

/// `varchar(200)` → `varchar` — the parenthesized-length strip both
/// reference vocabularies apply before membership tests.
/// Semantic defaultSql pins the decorators inject (entity-decorators.ts
/// semantic-default block, dal-py entity.py effective_default_sql): explicit
/// default_sql wins; otherwise created/updated _at derive clock_timestamp(),
/// created/updated _by derive 'system', version derives 1, and uuid
/// key/unique columns derive uuidv7().
fn effective_default_sql(phys: &ColumnMeta) -> Option<&'static str> {
    if let Some(d) = phys.default_sql {
        return Some(d);
    }
    match phys.audit {
        Some("created_at") | Some("updated_at") => return Some("clock_timestamp()"),
        Some("created_by") | Some("updated_by") => return Some("'system'"),
        Some("version") => return Some("1"),
        _ => {}
    }
    if phys.pg_type == "uuid" && (phys.key || phys.unique) {
        return Some("uuidv7()");
    }
    None
}

fn normalize_pg_type(pg_type: &str) -> String {
    let without_parens = match pg_type.find('(') {
        Some(idx) => &pg_type[..idx],
        None => pg_type,
    };
    without_parens.trim().to_lowercase()
}

fn is_textlike_pg_type(pg_type: &str) -> bool {
    TEXTLIKE_PG_TYPES.contains(&normalize_pg_type(pg_type).as_str())
}

/// constantDefaultValue — constant defaultSql → the served wire default.
/// None for volatile expressions and DEFAULT NULL. Hand-written scanner —
/// the regex crate stays deliberately un-admitted (RS-W07 ledger rule).
/// The reference whitelist: quoted strings `'(?:[^']|'')*'`, numeric
/// literals `-?\d+(\.\d+)?`, `true|false|null` case-insensitive.
fn constant_default_value(default_sql: Option<&str>, pg_type: &str) -> Option<Value> {
    let s = default_sql?.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_lowercase();
    if lower == "null" {
        return None;
    }
    let norm = normalize_pg_type(pg_type);
    let is_int_family = matches!(
        norm.as_str(),
        "int8" | "bigint" | "int4" | "int2" | "integer" | "smallint"
    );
    let is_numeric_family = matches!(norm.as_str(), "numeric" | "money" | "decimal");

    // quoted string literal — single quotes, doubled-quote escapes
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        let inner = &s[1..s.len() - 1];
        // validate the escape shape: a bare ' inside would break the literal
        let mut chars = inner.chars().peekable();
        let mut valid = true;
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            let lit = inner.replace("''", "'");
            if is_int_family {
                if lit.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                    && !lit.is_empty()
                    && let Ok(n) = lit.parse::<i64>()
                {
                    return Some(Value::Number(n as f64));
                }
                return Some(Value::string(lit));
            }
            // numeric/money/decimal → str-keyed decimal semantics deferred
            // (not measured) — the reference serves the literal string.
            return Some(Value::string(lit));
        }
        return None;
    }

    // boolean literal
    if lower == "true" {
        return Some(Value::Bool(true));
    }
    if lower == "false" {
        return Some(Value::Bool(false));
    }

    // numeric literal — hand-scanned: optional '-', digits, optional single
    // dot with digits on both sides of it
    let numeric_shape = {
        let bytes = s.as_bytes();
        let mut i = 0;
        if bytes.first() == Some(&b'-') {
            i = 1;
        }
        let int_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let int_digits = i - int_start;
        let mut frac_digits = 0;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            frac_digits = i - frac_start;
        }
        i == bytes.len() && int_digits > 0 && (frac_digits > 0 || !s.contains('.'))
    };
    if !numeric_shape {
        return None;
    }
    if is_int_family {
        if let Ok(n) = s.parse::<i64>() {
            return Some(Value::Number(n as f64));
        }
        return s.parse::<f64>().ok().map(Value::Number);
    }
    if is_numeric_family {
        return Some(Value::string(s));
    }
    if let Ok(n) = s.parse::<i64>() {
        Some(Value::Number(n as f64))
    } else {
        s.parse::<f64>().ok().map(Value::Number)
    }
}

/// columnTypeForPg — entity-class inferredPgType → MetaColumn type.
fn column_type_for_pg(pg_type: &str) -> &'static str {
    let norm = normalize_pg_type(pg_type);
    match norm.as_str() {
        "timestamptz" | "timestamp" => "datetime",
        "date" => "date",
        "boolean" | "bool" => "boolean",
        n if n.starts_with("json") => "text",
        n if [
            "int2", "int4", "int8", "float4", "float8", "numeric", "decimal", "money", "bigint",
            "smallint", "integer", "real", "double",
        ]
        .iter()
        .any(|p| n.starts_with(p)) =>
        {
            "number"
        }
        _ => "text",
    }
}

/// defaultQueryFlag — the derived default for a query flag: filterable
/// always; sortable never version; searchable never version/date/datetime
/// and only textlike physical types otherwise.
fn default_query_flag(
    flag: &str,
    key: &str,
    meta_type: Option<&str>,
    phys_pg_type: Option<&str>,
) -> bool {
    if flag == "filterable" {
        return true;
    }
    if flag == "sortable" {
        return key != "version";
    }
    if key == "version" || matches!(meta_type, Some("date") | Some("datetime")) {
        return false;
    }
    match phys_pg_type {
        None => true,
        Some(t) => is_textlike_pg_type(t),
    }
}

fn str_of(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
}

fn bool_of(v: Option<&Value>) -> Option<bool> {
    v.and_then(Value::as_bool)
}

fn audit_order_for(key: &str, extra_idx: &mut i64) -> i64 {
    if let Some(rank) = standard_audit_rank(key) {
        return AUDIT_ORDER_BASE + rank;
    }
    let idx = *extra_idx;
    *extra_idx += 1;
    AUDIT_ORDER_BASE + idx * 10
}

fn is_audit_actor(phys: &ColumnMeta) -> bool {
    matches!(phys.audit, Some("created_by") | Some("updated_by"))
        || phys.deletable == Some("deleted_by")
}

fn is_audited(phys: &ColumnMeta) -> bool {
    phys.audit.is_some() || phys.deletable.is_some()
}

/// The merge — (authored fragment, entity declaration) → merged wire meta.
/// `meta` is the authored fragment object; `entity` the macro-emitted
/// static declaration. Returns a NEW object — the reference spreads
/// `{...meta, columns}` at the end (key positions of the authored fragment
/// are preserved, `columns` overwritten in place).
pub fn with_column_constraints(meta: &Value, entity: &EntityMeta) -> Result<Value, DalError> {
    let cls = entity.entity_class;
    let authored = meta
        .as_object()
        .ok_or_else(|| merge_error(cls, "authored meta fragment is not an object".to_string()))?;

    let uid = str_of(authored.get("uid")).map(str::to_string);
    let display_field = str_of(authored.get("display_field")).map(str::to_string);

    // hidden:true is the ONLY authored opt-out — suppressed entirely
    let mut hidden_keys: Vec<String> = Vec::new();
    if let Some(cols) = authored.get("columns").and_then(Value::as_array) {
        for c in cols {
            if bool_of(c.as_object().and_then(|o| o.get("hidden"))) == Some(true)
                && let Some(k) = str_of(c.as_object().and_then(|o| o.get("key")))
            {
                hidden_keys.push(k.to_string());
            }
        }
    }

    let mut extra_audit_idx: i64 = 0;

    // phys lookup by column name
    let phys_by_key = |key: &str| entity.columns.iter().find(|c| c.name == key);

    // `@IanaOf` class bindings — instant sqlName → zone sqlName, inverted at
    // derivation: the binding is authored on the ZONE column, the served
    // `datetime_iana_toggle` derives on the INSTANT column. Hand-authoring the
    // toggle anywhere is drift — the class owns the binding
    // (column-constraints.ts:125-131).
    let mut iana_zone_by_instant: Vec<(&str, &str)> = Vec::new();
    for phys in entity.columns {
        if let Some(partner) = phys.iana_of {
            iana_zone_by_instant.push((partner, phys.name));
        }
    }

    // derivation injection — append order is byte contract:
    // nullable, default?, db_default?, max_length?, pg_type, managed?,
    // options_source?(actor), audited?, ref? — overwrites in place.
    let inject_derived = |col: &mut OrderedObject, phys: &ColumnMeta| {
        let key = col
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        col.insert("nullable", Value::Bool(phys.nullable));
        let default_sql = effective_default_sql(phys);
        if col.get("default").is_none()
            && let Some(dv) = constant_default_value(default_sql, phys.pg_type)
        {
            col.insert("default", dv);
        }
        if let Some(ds) = default_sql
            && !ds.trim().eq_ignore_ascii_case("null")
        {
            col.insert("db_default", Value::Bool(true));
        }
        if let Some(len) = phys.length {
            col.insert("max_length", Value::Number(len as f64));
        }
        col.insert("pg_type", Value::string(phys.pg_type));
        if phys.key_generated.is_some() {
            col.insert("managed", Value::Bool(true));
        }
        if is_audit_actor(phys) {
            col.insert("options_source", Value::string("audit.actors"));
        }
        if is_audited(phys) {
            col.insert("audited", Value::Bool(true));
        }
        if let Some(ref_entity) = phys.ref_entity {
            col.insert("type", Value::string("ref"));
            if is_audit_actor(phys) {
                col.insert(
                    "ref",
                    Value::object([
                        (
                            "entity_field".to_string(),
                            Value::string(format!("{key}_ref_entity")),
                        ),
                        (
                            "key_field".to_string(),
                            Value::string(format!("{key}_ref_key")),
                        ),
                    ]),
                );
            } else {
                col.insert(
                    "ref",
                    Value::object([("entity".to_string(), Value::string(ref_entity))]),
                );
            }
        }
        // Seq-bound: `format` + `seq.uuid`/`seq.name` are class facts — the
        // authored surface half (modes/default_mode/allow_create) merges
        // under the derived bound identity. The resolution mirrors the write
        // path: name `<table>.<field>`, uuid deterministic before the catalog
        // row exists (column-constraints.ts:185-194).
        if phys.sequence.is_some() {
            let bound_name = format!("{}.{}", entity.table, phys.name);
            col.insert("format", Value::string("sequence"));
            col.insert("system_generated", Value::Bool(true));
            let mut seq_out = match col.get("seq").and_then(Value::as_object) {
                Some(existing) => existing.clone(),
                None => OrderedObject::new(),
            };
            seq_out.insert("uuid", Value::string(sequence_bound_uuid(&bound_name)));
            seq_out.insert("name", Value::string(bound_name));
            col.insert("seq", Value::Object(seq_out));
        }
        // @FieldSecured — served secured/hot/personal_data are class facts:
        // derived here, never authorable (dal-py meta_merge.py L186-195).
        if phys.field_secured {
            col.insert("secured", Value::Bool(true));
            col.insert("hot", Value::Bool(phys.secured_hot));
            if phys.personal_data {
                col.insert("personal_data", Value::Bool(true));
            }
        }
        // writeMode lifecycle — served write_once/write_only derive from the
        // class fact, never authored (TS column-constraints.ts L235-236).
        if phys.write_mode == Some("once") {
            col.insert("write_once", Value::Bool(true));
        }
        if phys.write_mode == Some("only") {
            col.insert("write_only", Value::Bool(true));
        }
        // RS-H6 item 4 — depends_on cascade authoring: the macro attribute
        // `#[column(depends_on = "<pivot>")]` derives the served byte shape of
        // the TS authored fragment (entity-meta-merge golden case 17): both
        // `field` and `filter_field` bound to the pivot sibling. An authored
        // `depends_on` already present in the fragment wins verbatim — the
        // passthrough surface is never clobbered by derivation.
        if let Some(pivot) = phys.depends_on
            && col.get("depends_on").is_none()
        {
            col.insert(
                "depends_on",
                Value::object([
                    ("field".to_string(), Value::string(pivot)),
                    ("filter_field".to_string(), Value::string(pivot)),
                ]),
            );
        }
        // RS-H6 item 5 — `@Relation` end columns: `immutable` is a class fact
        // (the facet owns end mutability — ends are create-set, frozen
        // afterwards; repointing an edge is delete+create). Derived here,
        // never authored — the drift rejection lives in the validation spine
        // (column-constraints.ts:353-364).
        if let Some(rel) = entity.relation
            && (key == rel.parent_field || key == rel.child_field)
        {
            col.insert("immutable", Value::Bool(true));
        }
        // `@IanaOf` partner — the pair binding is a class fact like the seq
        // binding: the instant column's served meta carries the toggle naming
        // its zone column; never authored by hand (column-constraints.ts:199).
        if let Some((_, zone)) = iana_zone_by_instant
            .iter()
            .find(|(instant, _)| *instant == key)
        {
            col.insert(
                "datetime_iana_toggle",
                Value::object([("record_iana_field".to_string(), Value::string(*zone))]),
            );
        }
    };

    let with_audit_order = |col: &mut OrderedObject, extra_idx: &mut i64| {
        let audited = bool_of(col.get("audited")) == Some(true);
        let key = col
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if audited && col.get("order").is_none() && Some(key.as_str()) != uid.as_deref() {
            col.insert(
                "order",
                Value::Number(audit_order_for(&key, extra_idx) as f64),
            );
        }
    };

    // ── authored columns: validation spine + derivation injection ────────
    let mut columns: Vec<OrderedObject> = Vec::new();
    let empty: Vec<Value> = Vec::new();
    let authored_cols: &[Value] = authored
        .get("columns")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    for col_value in authored_cols {
        let Some(src) = col_value.as_object() else {
            continue;
        };
        let key = str_of(src.get("key")).unwrap_or("").to_string();
        if hidden_keys.iter().any(|k| k == &key) {
            continue;
        }
        let mut col = src.clone();
        let phys = phys_by_key(&key);
        // RS-H6 item 5 — authored `immutable` on a relation end is drift in
        // either direction: the facet owns end mutability, the authored
        // surface must not carry it at all (column-constraints.ts:356-364).
        if let Some(rel) = entity.relation
            && (key == rel.parent_field || key == rel.child_field)
            && src.get("immutable").is_some()
        {
            return Err(merge_error(
                cls,
                format!(
                    "column \"{key}\" authors immutable — the relation facet owns end mutability (ends are create-set, frozen afterwards); drop the authored value"
                ),
            ));
        }
        match phys {
            None => {
                if str_of(src.get("kind")) == Some("virtual") {
                    columns.push(col);
                    continue;
                }
                return Err(merge_error(
                    cls,
                    format!(
                        "meta column \"{key}\" has no matching column on the entity class — \
                         declare it on the class, or mark the column kind:\"calculated\" (@Calculated prop) / kind:\"virtual\" (decorate)"
                    ),
                ));
            }
            Some(phys) => {
                if let Some(kind) = str_of(src.get("kind")) {
                    return Err(merge_error(
                        cls,
                        format!(
                            "physical column \"{key}\" declares kind:\"{kind}\" — \
                             physical columns have no kind (drop it); the value already comes from SQL"
                        ),
                    ));
                }
                let restated: Vec<&str> = DERIVED_PROPS
                    .iter()
                    .filter(|p| src.get(p).is_some())
                    .copied()
                    .collect();
                if !restated.is_empty() {
                    return Err(merge_error(
                        cls,
                        format!(
                            "column \"{key}\" restates derived prop(s) {} — \
                             the entity class is the source; remove the authored value(s)",
                            restated.join(", ")
                        ),
                    ));
                }
                // @SequenceField — the binding is a class fact like ref/type:
                // `format:"sequence"` and seq.uuid/seq.name are DERIVED (the
                // entity owns them). The surface-config half (seq.modes/
                // default_mode/allow_create) stays authorable — placement
                // config, not binding (column-constraints.ts:683-705).
                if phys.sequence.is_some() {
                    if src.get("format").is_some() {
                        return Err(merge_error(
                            cls,
                            format!(
                                "column \"{key}\" authors format on a @SequenceField column — \
                                 the binding derives format:\"sequence\"; drop the authored value"
                            ),
                        ));
                    }
                    let authored_seq = src.get("seq").and_then(Value::as_object);
                    let identity_authored = match authored_seq {
                        Some(seq) => seq.get("uuid").is_some() || seq.get("name").is_some(),
                        None => false,
                    };
                    if identity_authored {
                        let bound_name = format!("{}.{}", entity.table, phys.name);
                        return Err(merge_error(
                            cls,
                            format!(
                                "column \"{key}\" authors seq.uuid/seq.name — \
                                 the binding derives them (\"{bound_name}\"); only seq.modes/default_mode/allow_create are authorable"
                            ),
                        ));
                    }
                } else if str_of(src.get("format")) == Some("sequence") || src.get("seq").is_some()
                {
                    return Err(merge_error(
                        cls,
                        format!(
                            "column \"{key}\" authors a sequence contract without @SequenceField on the entity class — \
                             the class owns the binding"
                        ),
                    ));
                }
                if key == "id" && Some(key.as_str()) != uid.as_deref() {
                    return Err(merge_error(
                        cls,
                        "system column \"id\" must never be authored — \
                         the surrogate PK is join/fkey plumbing only and stays out of the served contract"
                            .to_string(),
                    ));
                }
                if COMMON_SYSTEM_FIELD_KEYS.contains(&key.as_str()) {
                    let derived_type = column_type_for_pg(phys.pg_type);
                    if let Some(authored_type) = str_of(src.get("type"))
                        && authored_type != derived_type
                    {
                        return Err(merge_error(
                            cls,
                            format!(
                                "system column \"{key}\" authors type:\"{authored_type}\" but \
                                 the entity class {key} is {} (→ \"{derived_type}\") — drop the authored type or fix the declaration",
                                phys.pg_type
                            ),
                        ));
                    }
                }
                // anti-restatement + flag defaulting — type-aware derived defaults
                let phys_norm = normalize_pg_type(phys.pg_type);
                let col_type = str_of(src.get("type")).map(str::to_string);
                // system_generated is derived from the entity class
                // (@SequenceField binding) — never declared by hand
                // (column-constraints.ts:325-332).
                if src.get("system_generated").is_some() {
                    return Err(merge_error(
                        cls,
                        format!(
                            "column \"{key}\" authors system_generated — \
                             the flag is derived from the entity class (@SequenceField binding); never declared by hand"
                        ),
                    ));
                }
                // FLE class facts are derived, never authored — hand-authoring
                // them is drift (dal-py meta_merge.py piece 3.5).
                if src.get("secured").is_some()
                    || src.get("hot").is_some()
                    || src.get("personal_data").is_some()
                    || src.get("ownership_edge").is_some()
                {
                    return Err(merge_error(
                        cls,
                        format!(
                            "column \"{key}\" authors the secured class fact — secured/hot/personal_data/ownership_edge derive from the @FieldSecured/@OwnershipEdge declarations, never from authored meta"
                        ),
                    ));
                }
                // FLE query-power enforcement: a COLD secured column is
                // ciphertext at rest — no index, no ILIKE, no ORDER BY can
                // ever exist for it. Flags are forced OFF by derivation;
                // authoring any truthy is a construction contradiction.
                let cold_secured = phys.field_secured && !phys.secured_hot;
                if cold_secured {
                    let contradicted: Vec<&&str> = QUERY_FLAGS
                        .iter()
                        .filter(|f| bool_of(src.get(f)) == Some(true))
                        .collect();
                    if !contradicted.is_empty() {
                        let rendered: Vec<String> =
                            contradicted.iter().map(|f| format!("{f}:true")).collect();
                        return Err(merge_error(
                            cls,
                            format!(
                                "column \"{key}\" authors {} on a cold secured column — ciphertext carries no query power; either drop the flag{} or declare @FieldSecured({{ hot: true }}) (RAM query index)",
                                rendered.join(", "),
                                if contradicted.len() == 1 { "" } else { "s" },
                            ),
                        ));
                    }
                }
                let flag_default_for = |f: &str| {
                    if cold_secured {
                        return false;
                    }
                    default_query_flag(f, &key, col_type.as_deref(), Some(&phys_norm))
                };
                let restated_flags: Vec<&&str> = QUERY_FLAGS
                    .iter()
                    .filter(|f| {
                        src.get(f).is_some() && bool_of(src.get(f)) == Some(flag_default_for(f))
                    })
                    .collect();
                if !restated_flags.is_empty() {
                    let rendered: Vec<String> = restated_flags
                        .iter()
                        .map(|f| format!("{}:{}", f, bool_of(src.get(f)).unwrap_or(false)))
                        .collect();
                    return Err(merge_error(
                        cls,
                        format!(
                            "column \"{key}\" authors {} — {} the derived default; drop the flag{} \
                             (author flags only to narrow or to override a derived false)",
                            rendered.join(", "),
                            if restated_flags.len() == 1 {
                                "that is"
                            } else {
                                "those are"
                            },
                            if restated_flags.len() == 1 { "" } else { "s" },
                        ),
                    ));
                }
                // false-valued flag defaults merge BEFORE the derivation injection —
                // insertion order contractual: flags land ahead of nullable/pg_type.
                for f in QUERY_FLAGS {
                    if src.get(f).is_none() && !flag_default_for(f) {
                        col.insert(f, Value::Bool(false));
                    }
                }
                if bool_of(src.get("searchable")) == Some(true) && !is_textlike_pg_type(&phys_norm)
                {
                    return Err(merge_error(
                        cls,
                        format!(
                            "column \"{key}\" authors searchable:true on a non-ILIKE-safe column (pg type \"{phys_norm}\") — \
                             the wire search_in allowlist derives from the same physical types and would reject it; drop the flag"
                        ),
                    ));
                }
                inject_derived(&mut col, phys);
                with_audit_order(&mut col, &mut extra_audit_idx);
                columns.push(col);
            }
        }
    }

    // ── class → meta completeness: undeclared physical columns auto-derive ──
    let declared: Vec<String> = columns
        .iter()
        .filter_map(|c| c.get("key").and_then(Value::as_str).map(str::to_string))
        .collect();
    let ns = str_of(authored.get("entities_ns"))
        .unwrap_or("system")
        .to_string();
    let entity_key = str_of(authored.get("translation_key"))
        .or_else(|| str_of(authored.get("entity")))
        .unwrap_or(cls)
        .to_string();

    let mut derived_idx: i64 = 0;
    for phys in entity.columns {
        let key = phys.name.to_string();
        if declared.iter().any(|k| k == &key) || hidden_keys.iter().any(|k| k == &key) {
            continue;
        }
        // surrogate PK — join plumbing, never served unless it IS the uid
        if phys.key && Some(key.as_str()) != uid.as_deref() {
            continue;
        }
        let audited_field = is_audited(phys);
        let is_uid = Some(key.as_str()) == uid.as_deref();
        let col_type: &str = if phys.ref_entity.is_some() {
            "ref"
        } else {
            column_type_for_pg(phys.pg_type)
        };
        let label_key =
            if audited_field || is_uid || COMMON_SYSTEM_FIELD_KEYS.contains(&key.as_str()) {
                format!("system.common.fields.{key}")
            } else {
                format!("{ns}.entities.{entity_key}.fields.{key}")
            };
        let order = if is_uid {
            -1
        } else if audited_field {
            audit_order_for(&key, &mut extra_audit_idx)
        } else {
            let o = 1000 + derived_idx;
            derived_idx += 1;
            o
        };
        let mut col = OrderedObject::new();
        col.insert("key", Value::string(key.clone()));
        col.insert("label_key", Value::string(label_key));
        col.insert("type", Value::string(col_type));
        col.insert("order", Value::Number(order as f64));
        // the reference object literal carries these keys present-with-None —
        // wire null, never absent (dal-py meta_merge.py derived literal; the
        // golden bytes are the contract: `"sticky":null` et al. are served).
        col.insert(
            "sticky",
            if is_uid {
                Value::Bool(true)
            } else {
                Value::Null
            },
        );
        col.insert("default_visible", Value::Bool(false));
        col.insert(
            "audited",
            if audited_field {
                Value::Bool(true)
            } else {
                Value::Null
            },
        );
        col.insert(
            "searchable",
            if default_query_flag("searchable", &key, Some(col_type), Some(phys.pg_type)) {
                Value::Null
            } else {
                Value::Bool(false)
            },
        );
        col.insert(
            "sortable",
            if default_query_flag("sortable", &key, Some(col_type), None) {
                Value::Null
            } else {
                Value::Bool(false)
            },
        );
        col.insert(
            "options_source",
            if is_audit_actor(phys) {
                Value::string("audit.actors")
            } else {
                Value::Null
            },
        );
        if let Some(ref_entity) = phys.ref_entity {
            col.insert(
                "ref",
                Value::object([("entity".to_string(), Value::string(ref_entity))]),
            );
        }
        inject_derived(&mut col, phys);
        columns.push(col);
    }

    // ── unique groups — bare @Unique solo groups only (the uid's own
    //    uniqueness never enters the surface) ─────────────────────────────
    let served_keys: Vec<String> = columns
        .iter()
        .filter_map(|c| c.get("key").and_then(Value::as_str).map(str::to_string))
        .collect();
    for col in columns.iter_mut() {
        let key = col
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut groups: Vec<String> = entity
            .columns
            .iter()
            .filter(|p| {
                p.unique
                    && p.name == key
                    && Some(p.name) != uid.as_deref()
                    && served_keys.iter().any(|k| k == p.name)
            })
            .map(|p| format!("solo:{}", p.name))
            .collect();
        groups.sort();
        groups.dedup();
        if groups.is_empty() {
            continue;
        }
        if col.get("remote_check").is_some() {
            return Err(merge_error(
                cls,
                format!(
                    "column \"{key}\" authors remote_check but the entity class already derives unique group(s) {} for it — \
                     a mechanically checkable group needs no authored override; drop remote_check (or hide a member if the authored probe is genuinely richer)",
                    groups.join(", ")
                ),
            ));
        }
        col.insert(
            "uniques",
            Value::Array(groups.into_iter().map(Value::string).collect()),
        );
    }

    // ── identity column contract ─────────────────────────────────────────
    if let Some(uid_key) = &uid {
        let uid_idx = columns
            .iter()
            .position(|c| c.get("key").and_then(Value::as_str) == Some(uid_key.as_str()));
        let Some(uid_idx) = uid_idx else {
            return Err(merge_error(
                cls,
                format!(
                    "uid column \"{uid_key}\" is not served — \
                     the identity column can never be hidden:true or absent (order:-1, sticky, hidden-by-default, toggleable)"
                ),
            ));
        };
        let uid_col = &columns[uid_idx];
        let mut contradictions: Vec<String> = Vec::new();
        if bool_of(uid_col.get("sticky")) == Some(false) {
            contradictions.push("sticky:false".to_string());
        }
        if bool_of(uid_col.get("hideable")) == Some(false) {
            contradictions.push("hideable:false".to_string());
        }
        if bool_of(uid_col.get("default_visible")) == Some(true) {
            contradictions.push("default_visible:true".to_string());
        }
        if let Some(order) = uid_col.get("order")
            && order.as_number() != Some(-1.0)
        {
            contradictions.push(format!("order:{}", order.as_number().unwrap_or(0.0) as i64));
        }
        if !contradictions.is_empty() {
            return Err(merge_error(
                cls,
                format!(
                    "uid column \"{uid_key}\" authors {} — \
                     the uid contract is fixed (order:-1, sticky:true, default_visible:false, user-toggleable); drop the authored value(s)",
                    contradictions.join(", ")
                ),
            ));
        }
        let fixed = &mut columns[uid_idx];
        fixed.insert("order", Value::Number(-1.0));
        fixed.insert("sticky", Value::Bool(true));
        fixed.insert("default_visible", Value::Bool(false));
    }

    // RS-H6 item 5 — relation entities reshape the identity contract
    // (column-constraints.ts:1198-1240): directed parent→child edges have no
    // single-column identity — display_field/display_name are FORBIDDEN, the
    // pinned-column requirement is EXEMPT, an authored pin throws, and every
    // facet field must resolve to a SERVED column.
    if let Some(rel) = entity.relation {
        if display_field.is_some() {
            return Err(merge_error(
                cls,
                "relation entities never declare display_field —                  a directed parent→child edge has no single-column identity; the display is viewpoint-dependent (relation facet)"
                    .to_string(),
            ));
        }
        if str_of(authored.get("display_name")).is_some() {
            return Err(merge_error(
                cls,
                "relation entities never declare display_name —                  a static template would fork the viewpoint-dependent display contract owned by the relation facet"
                    .to_string(),
            ));
        }
        let mut facet_keys: Vec<(&str, &str)> = vec![
            ("parent_field", rel.parent_field),
            ("child_field", rel.child_field),
        ];
        if let Some(t) = rel.type_field {
            facet_keys.push(("type_field", t));
        }
        for (role, key) in &facet_keys {
            if !columns
                .iter()
                .any(|c| c.get("key").and_then(Value::as_str) == Some(*key))
            {
                return Err(merge_error(
                    cls,
                    format!(
                        "relation {role} \"{key}\" is not a served column —                          relation facet fields must resolve to served columns (never hidden:true, never absent)"
                    ),
                ));
            }
        }
        if columns.iter().any(|c| {
            bool_of(c.get("sticky")) == Some(true) && bool_of(c.get("hideable")) == Some(false)
        }) {
            return Err(merge_error(
                cls,
                "relation entities carry no pinned column —                  the edge's identity is composite and viewpoint-dependent"
                    .to_string(),
            ));
        }
    } else {
        // pinned identity column — declared, or derived from display_field
        let has_pin = columns.iter().any(|c| {
            bool_of(c.get("sticky")) == Some(true) && bool_of(c.get("hideable")) == Some(false)
        });
        if !has_pin {
            let Some(df) = &display_field else {
                return Err(merge_error(
                cls,
                "no pinned column (sticky:true + hideable:false) and display_field is not declared — \
                 every entity needs at least one always-visible identity column"
                    .to_string(),
            ));
            };
            let df_idx = columns
                .iter()
                .position(|c| c.get("key").and_then(Value::as_str) == Some(df.as_str()));
            let Some(df_idx) = df_idx else {
                return Err(merge_error(
                    cls,
                    format!(
                        "no pinned column (sticky:true + hideable:false) and display_field \"{df}\" names no served column — \
                     the pin cannot derive from a hidden/absent column"
                    ),
                ));
            };
            let df_col = &columns[df_idx];
            if df_col.get("key").and_then(Value::as_str) == uid.as_deref() {
                return Err(merge_error(
                    cls,
                    format!(
                        "display_field \"{df}\" is the uid — \
                     the uid is always user-toggleable and can never carry the pinned-identity contract; \
                     name a different display_field or pin another column explicitly"
                    ),
                ));
            }
            if bool_of(df_col.get("hideable")) == Some(true)
                || bool_of(df_col.get("sticky")) == Some(false)
            {
                let which = if bool_of(df_col.get("hideable")) == Some(true) {
                    "hideable:true"
                } else {
                    "sticky:false"
                };
                return Err(merge_error(
                    cls,
                    format!(
                        "display_field \"{df}\" is explicitly {which} — \
                     un-pinning the mandatory identity pin needs an explicit pinned column (sticky:true + hideable:false) declared elsewhere"
                    ),
                ));
            }
            let pinned = &mut columns[df_idx];
            // overwrite-in-place semantics: sticky lands in place when authored,
            // appends when absent — the upsert IS the reference mutation.
            pinned.insert("sticky", Value::Bool(true));
            pinned.insert("hideable", Value::Bool(false));
        }
    }

    // display_field write contract — the user-authored identity is REQUIRED
    // on the wire: nullable:false served, min_length 5, max_length 255.
    if let Some(df) = &display_field
        && let Some(w_idx) = columns
            .iter()
            .position(|c| c.get("key").and_then(Value::as_str) == Some(df.as_str()))
    {
        let w_col = &columns[w_idx];
        let kind = str_of(w_col.get("kind"));
        let writable = !matches!(kind, Some("calculated") | Some("virtual"))
            && bool_of(w_col.get("managed")) != Some(true)
            && bool_of(w_col.get("audited")) != Some(true)
            && Some(df.as_str()) != uid.as_deref();
        if writable {
            let w_col = &mut columns[w_idx];
            w_col.insert("nullable", Value::Bool(false));
            if w_col.get("min_length").is_none() {
                w_col.insert("min_length", Value::Number(5.0));
            }
            if w_col.get("max_length").is_none() {
                w_col.insert("max_length", Value::Number(255.0));
            }
        }
    }

    // `{...meta, columns}` — authored key positions preserved, columns
    // overwritten in place.
    let mut out = authored.clone();
    out.insert(
        "columns",
        Value::Array(columns.into_iter().map(Value::Object).collect()),
    );
    Ok(Value::Object(out))
}
