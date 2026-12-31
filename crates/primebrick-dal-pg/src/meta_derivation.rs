//! meta_derivation — the rust port of the TS reference meta-derivation
//! machinery (`getEntityPersistenceMeta`, entity-decorators.ts) plus the
//! decorator-registration semantics the derivation consumes, transliterated
//! from the proven-green python mirror (`primebrick_dal/meta_derivation.py`).
//!
//! The measured contract (fabric-spec surface `entity-meta-derivation`, 66
//! frozen cases): a language-neutral wire-shaped declaration materializes
//! into column registrations + class facts — the SAME facts the TS
//! decorators write into META — and the derivation produces the persistence
//! meta, or refuses with a byte-exact typed error. The refusal plane IS
//! contract: 41 of the 66 frozen cases are validation refusals.
//!
//! Error typing: TS distinguishes TypeError from Error in the frozen
//! messages ("TypeError: …" vs "Error: …") — mirrored here by the two
//! variants of [`DeriveError`]; the outcome capture formats the prefix.

use primebrick_core::Value;
use primebrick_core::sequence::parse_sequence_pattern;
use sha2::{Digest, Sha256};

use crate::tzif::ZoneInfo;

// ─── error vocabulary — the TS error-class distinction is contract ─────────

#[derive(Debug, Clone)]
pub enum DeriveError {
    /// Mirror of TS `new TypeError(…)`.
    Type(String),
    /// Mirror of TS `new Error(…)`.
    Js(String),
}

impl DeriveError {
    pub fn render(&self) -> String {
        match self {
            Self::Type(m) => format!("TypeError: {m}"),
            Self::Js(m) => format!("Error: {m}"),
        }
    }
}

fn type_err<T>(msg: impl Into<String>) -> Result<T, DeriveError> {
    Err(DeriveError::Type(msg.into()))
}

fn js_err<T>(msg: impl Into<String>) -> Result<T, DeriveError> {
    Err(DeriveError::Js(msg.into()))
}

// ─── sequence-bound uuid — entity-decorators.ts:910 mirror ─────────────────

/// Mirror of sequenceBoundUuid — sha256 of the namespaced seed formatted as
/// a uuid (v5-style bits; a private deterministic scheme).
pub fn sequence_bound_uuid(seed: &str) -> String {
    let mut h = Sha256::new();
    h.update(format!("primebrick.sequence|{seed}").as_bytes());
    let digest = h.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let variant_nibble = ((u8::from_str_radix(&hex[16..17], 16).unwrap_or(0) & 0x3) | 0x8) as usize;
    let variant = format!("{variant_nibble:x}");
    format!(
        "{}-{}-5{}-{}{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        variant,
        &hex[17..20],
        &hex[20..32]
    )
}

// ─── type inference — entity-ts-to-pg.ts runtime cascade ───────────────────

const COLUMN_DEFAULT_UUID_V7: &str = "uuidv7()";
const COLUMN_DEFAULT_UUID_V4: &str = "gen_random_uuid()";

fn auditable_type_pin(t: &str) -> &'static str {
    match t {
        "CREATED_AT" => "timestamptz",
        "CREATED_BY" => "text",
        "UPDATED_AT" => "timestamptz",
        "UPDATED_BY" => "text",
        "VERSION" => "int4",
        _ => "text",
    }
}

fn deletable_type_pin(t: &str) -> &'static str {
    match t {
        "DELETED_AT" => "timestamptz",
        "DELETED_BY" => "text",
        _ => "text",
    }
}

fn js_type_pin(t: &str) -> &'static str {
    match t {
        "instant" => "timestamptz",
        "decimal" => "numeric",
        "vector" => "vector",
        "bigint" => "int8",
        _ => "text",
    }
}

/// Numeric facts of a column registration as the type cascade consumes them.
pub struct TypeHints<'a> {
    pub property_key: &'a str,
    pub explicit_pg_type: Option<&'a str>,
    pub length: Option<f64>,
    pub precision: Option<f64>,
    pub scale: Option<f64>,
    pub auditable_type: Option<&'a str>,
    pub deletable_type: Option<&'a str>,
    pub synchronizable_type: Option<&'a str>,
    pub is_key: bool,
    pub key_generated: Option<&'a str>,
    pub js_type: Option<&'a str>,
}

/// Mirror of applyTypeModifiers — length folds into varchar/char/vector,
/// precision/scale into numeric or any base verbatim. Error messages are
/// byte-exact reference text (JsError class).
fn apply_type_modifiers(base_type: &str, h: &TypeHints) -> Result<String, DeriveError> {
    let t = base_type.trim();
    // already-modified types pass through verbatim — \w\s*\(.*\)$ shape.
    if modifier_parens_present(t) {
        return Ok(t.to_string());
    }
    let prop = h.property_key;
    if let Some(length) = h.length {
        if length <= 0.0 {
            return js_err(format!("Invalid length for {prop}: {length}"));
        }
        if matches!(t, "text" | "varchar" | "character varying") {
            return Ok(format!("varchar({})", length as i64));
        }
        if matches!(t, "char" | "character") {
            return Ok(format!("char({})", length as i64));
        }
        if t == "vector" {
            return Ok(format!("vector({})", length as i64));
        }
    }
    if h.precision.is_some() || h.scale.is_some() {
        let p = h.precision;
        let s = h.scale;
        match p {
            None => return js_err(format!("Invalid precision for {prop}: null")),
            Some(pv) if pv <= 0.0 => return js_err(format!("Invalid precision for {prop}: {pv}")),
            _ => {}
        }
        if let Some(sv) = s
            && sv < 0.0
        {
            return js_err(format!("Invalid scale for {prop}: {sv}"));
        }
        let pv = p.unwrap();
        let base = if matches!(t, "numeric" | "decimal") {
            "numeric".to_string()
        } else {
            t.to_string()
        };
        return Ok(match s {
            None => format!("{}({})", base, pv as i64),
            Some(sv) => format!("{}({},{})", base, pv as i64, sv as i64),
        });
    }
    Ok(t.to_string())
}

/// `\w\s*\(.*\)$` — a word char, optional whitespace, an opening paren with
/// anything inside, anchored at the end.
fn modifier_parens_present(t: &str) -> bool {
    let bytes = t.as_bytes();
    if bytes.len() < 3 || !t.ends_with(')') {
        return false;
    }
    // find the opening paren; the char before it (allowing whitespace) must be a word char
    let mut idx = bytes.len() - 1;
    let mut depth = 0i32;
    let mut open = None;
    while idx > 0 {
        if bytes[idx] == b')' {
            depth += 1;
        } else if bytes[idx] == b'(' {
            depth -= 1;
            if depth == 0 {
                open = Some(idx);
                break;
            }
        }
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    let Some(open_idx) = open else { return false };
    let mut j = open_idx;
    while j > 0 && (bytes[j - 1] == b' ' || bytes[j - 1] == b'\t') {
        j -= 1;
    }
    j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_')
}

/// Mirror of inferPgTypeFromEntityColumn on the RUNTIME cascade — no
/// annotation ever reaches this plane in the reference (erased at
/// transpile): explicit pgType wins, then semantic pins, then the jsType
/// pin, then the non-authoritative 'text' fallback.
pub fn infer_pg_type(h: &TypeHints) -> Result<String, DeriveError> {
    let base: String = if let Some(explicit) = h.explicit_pg_type {
        if !explicit.trim().is_empty() {
            explicit.trim().to_string()
        } else {
            infer_pg_type_semantic(h)
        }
    } else {
        infer_pg_type_semantic(h)
    };
    apply_type_modifiers(&base, h)
}

/// Mirror of resolvePgTypeForSchema — the SCHEMA cascade (entity-ts-to-pg.ts:244).
/// Same pin order as the runtime infer cascade, but there is no `text`
/// fallback: when nothing resolves and no annotation exists (always, on the
/// wire plane — annotations are erased at transpile and the fixture passes
/// an empty map) the reference THROWS. An explicit pgType trimming to empty
/// is falsy in the reference and falls through to the pins exactly like an
/// absent one.
pub fn resolve_pg_type_for_schema(h: &TypeHints) -> Result<String, DeriveError> {
    // `explicitPgType?.trim() ?? pins` — nullish coalescing: a present-but-empty
    // explicit IS the base (never falls to the pins); `if (base)` then routes the
    // empty string to the throw exactly like an unresolvable one.
    let base = match h.explicit_pg_type {
        Some(e) => e.trim().to_string(),
        None => infer_pg_type_semantic_schema(h),
    };
    if !base.is_empty() {
        return apply_type_modifiers(&base, h);
    }
    js_err(format!(
        "No type information for {} — run the schema pipeline with static annotation extraction",
        h.property_key
    ))
}

/// The schema-cascade pin chain — unlike the runtime infer cascade there is
/// no terminal `text` fallback: an unresolvable column yields the empty
/// sentinel so the caller throws.
fn infer_pg_type_semantic_schema(h: &TypeHints) -> String {
    if let Some(at) = h.auditable_type {
        return auditable_type_pin(at).to_string();
    }
    if let Some(dt) = h.deletable_type {
        return deletable_type_pin(dt).to_string();
    }
    if h.synchronizable_type.is_some() {
        return "timestamptz".to_string();
    }
    if h.is_key && h.key_generated.unwrap_or("identity") == "identity" {
        return "int8".to_string();
    }
    if let Some(jt) = h.js_type {
        return js_type_pin(jt).to_string();
    }
    String::new()
}

fn infer_pg_type_semantic(h: &TypeHints) -> String {
    if let Some(at) = h.auditable_type {
        return auditable_type_pin(at).to_string();
    }
    if let Some(dt) = h.deletable_type {
        return deletable_type_pin(dt).to_string();
    }
    if h.synchronizable_type.is_some() {
        return "timestamptz".to_string();
    }
    if h.is_key && h.key_generated.unwrap_or("identity") == "identity" {
        return "int8".to_string();
    }
    if let Some(jt) = h.js_type {
        return js_type_pin(jt).to_string();
    }
    "text".to_string()
}

// ─── insertion-ordered string-keyed map — the python-dict semantics ────────
// insert-if-absent appends; overwrite keeps the original position; removal
// deletes the entry. Iteration order IS insertion order (validation order
// is contract — the first refusal wins).

#[derive(Debug, Clone)]
pub struct OrderedMap<V> {
    entries: Vec<(String, V)>,
}

impl<V> OrderedMap<V> {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
    pub fn contains(&self, key: &str) -> bool {
        self.entries.iter().any(|(k, _)| k == key)
    }
    pub fn insert(&mut self, key: impl Into<String>, value: V) {
        let key = key.into();
        if let Some(slot) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.entries.push((key, value));
        }
    }
    pub fn remove(&mut self, key: &str) {
        self.entries.retain(|(k, _)| k != key);
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.entries.iter().map(|(k, _)| k)
    }
}

impl<V> Default for OrderedMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

// ─── the registration model — what the decorators write, mirror of META ────

#[derive(Debug, Clone, Default)]
pub struct ColumnReg {
    pub sql_name: String,
    pub is_key: bool,
    pub is_unique: bool,
    pub nullable: Option<bool>,
    pub nullable_authored: Option<bool>,
    pub key_generated: Option<String>,
    pub default_sql: Option<String>,
    pub pg_type: Option<String>,
    pub length: Option<f64>,
    pub precision: Option<f64>,
    pub scale: Option<f64>,
    pub js_type: Option<String>,
    pub write_mode: Option<String>,
    pub uniques: Option<Vec<UniqueMembership>>,
    pub field_secured: bool,
    pub secured_hot: bool,
    pub personal_data: bool,
    pub iana_of: Option<String>,
    pub seq_bound: Option<SeqBound>,
    pub ref_entity: Option<String>,
    pub is_auditable: Option<bool>,
    pub auditable_type: Option<String>,
    pub clone_type: Option<String>,
    pub is_clone: Option<bool>,
    pub is_deletable: Option<bool>,
    pub deletable_type: Option<String>,
    pub ownership_edge: Option<String>,
    pub is_partition: Option<bool>,
    pub partition_opts: PartitionOpts,
    pub is_retention: Option<bool>,
    pub retention_duration: Option<String>,
    pub index_opts: Option<IndexOpts>,
    pub reason_of: Option<String>,
    pub foreign_key: Option<ForeignKeyReg>,
}

#[derive(Debug, Clone)]
pub struct UniqueMembership {
    pub name: String,
    pub order: f64,
}

#[derive(Debug, Clone)]
pub struct SeqBound {
    pub pattern: String,
    pub step: i64,
    pub start: i64,
    pub tz: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PartitionOpts {
    pub interval: Option<String>,
    pub keep_table: Option<bool>,
    pub premake: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct IndexOpts {
    pub name: Option<String>,
    pub using: Option<String>,
    pub opclass: Option<String>,
    pub where_clause: Option<String>,
    pub order: Option<f64>,
    pub sort: Option<String>,
    pub nulls: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ForeignKeyReg {
    pub target: TargetSpec,
    pub column: Option<String>,
    pub on_delete: Option<String>,
    pub on_update: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TargetSpec {
    pub table_name: String,
    pub table_schema: String,
    pub class_name: String,
    pub columns: OrderedMap<ColumnReg>,
    pub is_entity: bool,
}

#[derive(Debug, Clone)]
pub struct UniqueIndexSpec {
    pub name: String,
    pub where_clause: Option<String>,
    pub alive_only: Option<bool>,
    pub nulls_not_distinct: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ClassIndexSpec {
    pub name: String,
    pub columns: Vec<ClassIndexMember>,
    pub where_clause: Option<String>,
    pub using: Option<String>,
    pub opclass: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ClassIndexMember {
    pub name: String,
    pub sort: Option<String>,
    pub nulls: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PartitionChildOfSpec {
    pub parent: TargetSpec,
    pub ref_prop: String,
    pub parent_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EventsSpec {
    Absent,
    OptOut,
    Except(Vec<String>),
}

/// The `@Relation` facet carried through the pipeline — property keys, exactly
/// like the reference facet; the derivation resolves them to sql names via
/// the column registrations (entity-decorators.ts:2203-2222).
#[derive(Debug, Clone)]
pub struct RelationSpec {
    pub parent_field: String,
    pub child_field: String,
    pub type_field: Option<String>,
    pub hierarchical: bool,
}

pub struct EntitySpec {
    pub table_name: String,
    pub table_schema: String,
    pub class_name: String,
    pub columns: OrderedMap<ColumnReg>,
    pub calculated: OrderedMap<CalculatedReg>,
    pub unique_indexes: OrderedMap<UniqueIndexSpec>,
    pub index_specs: OrderedMap<ClassIndexSpec>,
    pub partition_child_of: Option<PartitionChildOfSpec>,
    pub audit_trail: bool,
    pub events: EventsSpec,
    pub relation: Option<RelationSpec>,
}

#[derive(Debug, Clone)]
pub struct CalculatedReg {
    pub sql_name: String,
    pub expr: String,
    pub pg_type: Option<String>,
    pub nullable: Option<bool>,
}

// ─── wire input reading — the ext-json transport boundary ──────────────────
// Integers arrive as Value::BigInt over the ext-json transport; the JSON.parse
// boundary of the reference yields plain numbers. Both forms are accepted
// everywhere a numeric fact is read — the re-typing IS the honest boundary.

pub fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

fn wire_str(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.to_string())
}

fn wire_bool(v: &Value) -> Option<bool> {
    v.as_bool()
}

fn wire_num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => Some(*n),
        Value::BigInt(b) => b.to_string().parse::<f64>().ok(),
        _ => None,
    }
}

fn present(v: Option<&Value>) -> Option<&Value> {
    v.filter(|x| !x.is_null())
}

// ─── target materialization — the fixture's synthesized FK/child parents ───

fn touch_column<'a>(columns: &'a mut OrderedMap<ColumnReg>, prop: &str) -> &'a mut ColumnReg {
    if !columns.contains(prop) {
        columns.insert(
            prop,
            ColumnReg {
                sql_name: prop.to_string(),
                ..Default::default()
            },
        );
    }
    columns.get_mut(prop).unwrap()
}

fn materialize_fk_target(
    table_name: &str,
    schema: &str,
    partitioned: bool,
    no_key: bool,
) -> TargetSpec {
    let mut columns = OrderedMap::new();
    if !no_key {
        let reg = touch_column(&mut columns, "uuid");
        reg.is_key = true;
        reg.nullable = Some(false);
        reg.key_generated = Some("identity".to_string());
        reg.sql_name = "uuid".to_string();
        reg.pg_type = Some("uuid".to_string());
    }
    if partitioned {
        let reg = touch_column(&mut columns, "ts");
        reg.sql_name = "ts".to_string();
        reg.pg_type = Some("timestamptz".to_string());
        reg.is_partition = Some(true);
        reg.nullable = Some(false);
    }
    TargetSpec {
        table_name: table_name.to_string(),
        table_schema: schema.to_string(),
        class_name: format!("Target_{table_name}"),
        columns,
        is_entity: true,
    }
}

fn materialize_child_of_parent(table_name: &str, schema: &str, not_entity: bool) -> TargetSpec {
    let mut columns = OrderedMap::new();
    {
        let reg = touch_column(&mut columns, "uuid");
        reg.is_key = true;
        reg.nullable = Some(false);
        reg.key_generated = Some("identity".to_string());
        reg.sql_name = "uuid".to_string();
        reg.pg_type = Some("uuid".to_string());
    }
    {
        let reg = touch_column(&mut columns, "code");
        reg.sql_name = "code".to_string();
        reg.pg_type = Some("text".to_string());
    }
    {
        let reg = touch_column(&mut columns, "ts");
        reg.sql_name = "ts".to_string();
        reg.pg_type = Some("timestamptz".to_string());
        reg.is_partition = Some(true);
        reg.nullable = Some(false);
    }
    TargetSpec {
        table_name: table_name.to_string(),
        table_schema: schema.to_string(),
        class_name: format!("Parent_{table_name}"),
        columns,
        is_entity: !not_entity,
    }
}

// ─── materialize_decl — the fixture's decorator-application semantics ──────

pub fn materialize_decl(doc: &Value) -> Result<EntitySpec, DeriveError> {
    let schema = present(obj_get(doc, "schema"))
        .and_then(wire_str)
        .unwrap_or_else(|| "fixture".to_string());
    let table_name = present(obj_get(doc, "table_name"))
        .and_then(wire_str)
        .unwrap_or_default();
    let mut spec = EntitySpec {
        table_name,
        table_schema: schema.clone(),
        class_name: "FixtureEntity".to_string(),
        columns: OrderedMap::new(),
        calculated: OrderedMap::new(),
        unique_indexes: OrderedMap::new(),
        index_specs: OrderedMap::new(),
        partition_child_of: None,
        audit_trail: false,
        events: EventsSpec::Absent,
        relation: None,
    };

    let empty_cols = Vec::new();
    let cols_arr = obj_get(doc, "columns")
        .and_then(Value::as_array)
        .map(|a| a.to_vec())
        .unwrap_or(empty_cols);

    for col in &cols_arr {
        let prop = present(obj_get(col, "property_key"))
            .and_then(wire_str)
            .unwrap_or_default();

        // @Calculated — registered FIRST; the physical registration lands
        // after it only in the deliberate-conflict scenario (also_physical).
        if let Some(calc_expr) = present(obj_get(col, "calculated")).and_then(wire_str) {
            spec.calculated.insert(
                prop.clone(),
                CalculatedReg {
                    sql_name: prop.clone(),
                    expr: calc_expr,
                    pg_type: None,
                    nullable: None,
                },
            );
            spec.columns.remove(&prop);
            if !present(obj_get(col, "also_physical"))
                .and_then(wire_bool)
                .unwrap_or(false)
            {
                continue;
            }
        }

        // @Key() — applied BEFORE @Column in the fixture (W6.5 fidelity note).
        if present(obj_get(col, "key"))
            .and_then(wire_bool)
            .unwrap_or(false)
        {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_key = true;
            reg.nullable = Some(false);
            // mirror of `col.keyGenerated or reg.keyGenerated or "identity"` —
            // JS-or semantics: empty strings fall through the chain.
            let wire_kg = present(obj_get(col, "key_generated"))
                .and_then(wire_str)
                .filter(|s| !s.is_empty());
            reg.key_generated = Some(
                wire_kg
                    .or_else(|| reg.key_generated.clone().filter(|s| !s.is_empty()))
                    .unwrap_or_else(|| "identity".to_string()),
            );
            if let Some(kds) = present(obj_get(col, "key_default_sql")).and_then(wire_str) {
                reg.default_sql = Some(kds);
            }
        }

        // @Column(opts) — the storage-fact registration.
        {
            let sql_name = present(obj_get(col, "sql_name")).and_then(wire_str);
            let pg_type = present(obj_get(col, "pg_type")).and_then(wire_str);
            let length = present(obj_get(col, "length")).and_then(wire_num);
            let precision = present(obj_get(col, "precision")).and_then(wire_num);
            let scale = present(obj_get(col, "scale")).and_then(wire_num);
            let nullable = present(obj_get(col, "nullable")).and_then(wire_bool);
            let default_sql = present(obj_get(col, "default_sql")).and_then(wire_str);
            let default_enum = present(obj_get(col, "default_enum")).and_then(wire_str);
            let js_type = present(obj_get(col, "js_type")).and_then(wire_str);
            let write_mode = present(obj_get(col, "write_mode")).and_then(wire_str);

            if default_sql.is_some() && default_enum.is_some() {
                return type_err(
                    "@Column({ … }): 'default' (ColumnDefault enum) and 'defaultSql' (raw) are mutually exclusive",
                );
            }
            let reg = touch_column(&mut spec.columns, &prop);
            if let Some(v) = sql_name {
                reg.sql_name = v;
            }
            if let Some(v) = pg_type {
                reg.pg_type = Some(v);
            }
            if let Some(v) = length {
                reg.length = Some(v);
            }
            if let Some(v) = precision {
                reg.precision = Some(v);
            }
            if let Some(v) = scale {
                reg.scale = Some(v);
            }
            if let Some(v) = nullable {
                reg.nullable = Some(v);
                reg.nullable_authored = Some(true);
            }
            if let Some(v) = default_enum {
                reg.default_sql = Some(
                    if v == "UUID_V4_DEFAULT_GENERATED" {
                        COLUMN_DEFAULT_UUID_V4
                    } else {
                        COLUMN_DEFAULT_UUID_V7
                    }
                    .to_string(),
                );
            }
            if let Some(v) = default_sql {
                reg.default_sql = Some(v);
            }
            if let Some(v) = js_type {
                reg.js_type = Some(v);
            }
            if let Some(v) = write_mode
                && v != "full"
            {
                reg.write_mode = Some(v);
            }
        }

        // @Unique() / @Unique(name, order)
        if present(obj_get(col, "unique"))
            .and_then(wire_bool)
            .unwrap_or(false)
        {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_unique = true;
            if reg.nullable.is_none() {
                reg.nullable = Some(false);
            }
        }
        if let Some(ug) = present(obj_get(col, "unique_group")) {
            let name = present(obj_get(ug, "name"))
                .and_then(wire_str)
                .unwrap_or_default();
            let order = present(obj_get(ug, "order"))
                .and_then(wire_num)
                .unwrap_or(0.0);
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_unique = true;
            if reg.nullable.is_none() {
                reg.nullable = Some(false);
            }
            let uniques = reg.uniques.get_or_insert_with(Vec::new);
            if let Some(existing) = uniques.iter_mut().find(|u| u.name == name) {
                existing.order = order;
            } else {
                uniques.push(UniqueMembership { name, order });
            }
        }

        // @FieldSecured
        if present(obj_get(col, "field_secured"))
            .and_then(wire_bool)
            .unwrap_or(false)
        {
            let personal = present(obj_get(col, "personal_data"))
                .and_then(wire_bool)
                .unwrap_or(false);
            let hot = present(obj_get(col, "secured_hot"))
                .and_then(wire_bool)
                .unwrap_or(false);
            let reg = touch_column(&mut spec.columns, &prop);
            reg.field_secured = true;
            if hot {
                reg.secured_hot = true;
            }
            if personal {
                reg.personal_data = true;
            }
        }

        // @IanaOf — decorator-time: non-empty partner, never self-binding.
        if let Some(iana_val) = present(obj_get(col, "iana_of")) {
            let where_ = format!("FixtureEntity.{prop}");
            let partner = wire_str(iana_val);
            match &partner {
                None => {
                    return type_err(format!(
                        "{where_}: @IanaOf requires the instant partner property name"
                    ));
                }
                Some(p) if p.trim().is_empty() => {
                    return type_err(format!(
                        "{where_}: @IanaOf requires the instant partner property name"
                    ));
                }
                Some(p) if *p == prop => {
                    return type_err(format!(
                        "{where_}: @IanaOf cannot bind the column to itself"
                    ));
                }
                _ => {}
            }
            let reg = touch_column(&mut spec.columns, &prop);
            reg.iana_of = partner;
        }

        // @SequenceField — decorator-time validation mirror.
        if let Some(seq_val) = present(obj_get(col, "sequence")) {
            let where_ = format!("FixtureEntity.{prop}");
            let pattern = present(obj_get(seq_val, "pattern")).and_then(wire_str);
            if let Err(msg) = parse_sequence_pattern(pattern.as_deref().unwrap_or("")) {
                return type_err(format!(
                    "{where_}: @SequenceField pattern is invalid — {msg}"
                ));
            }
            let step_raw = obj_get(seq_val, "step");
            let step = wire_integral(step_raw);
            match step {
                Some(0) => {
                    return type_err(format!(
                        "{where_}: @SequenceField step must be a non-zero bigint"
                    ));
                }
                None => {
                    return type_err(format!(
                        "{where_}: @SequenceField step must be a non-zero bigint"
                    ));
                }
                _ => {}
            }
            let start = wire_integral(obj_get(seq_val, "start"));
            if start.is_none() {
                return type_err(format!("{where_}: @SequenceField start must be a bigint"));
            }
            let tz = match present(obj_get(col, "sequence_tz")).and_then(wire_str) {
                Some(stz) => Some(stz),
                None => present(obj_get(seq_val, "tz")).and_then(wire_str),
            };
            if let Some(tz_name) = &tz
                && ZoneInfo::load(tz_name).is_err()
            {
                return type_err(format!(
                    "{where_}: @SequenceField tz must be an IANA zone or null"
                ));
            }
            let reg = touch_column(&mut spec.columns, &prop);
            reg.seq_bound = Some(SeqBound {
                pattern: pattern.unwrap_or_default(),
                step: step.unwrap(),
                start: start.unwrap(),
                tz,
            });
        }

        // @Ref
        if let Some(ref_target) = present(obj_get(col, "ref")).and_then(wire_str) {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.ref_entity = Some(ref_target);
        }

        // @AuditableField
        if let Some(auditable) = present(obj_get(col, "auditable")).and_then(wire_str) {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_auditable = Some(true);
            reg.auditable_type = Some(auditable);
        }

        // @CloneField — boolean true or a discriminant string.
        if let Some(clone_val) = present(obj_get(col, "clone")) {
            let clone_type = wire_str(clone_val).unwrap_or_else(|| "CLONED_FROM".to_string());
            let reg = touch_column(&mut spec.columns, &prop);
            reg.clone_type = Some(clone_type.clone());
            reg.nullable = Some(true);
            if clone_type == "CLONED_FROM" {
                reg.is_clone = Some(true);
            }
        }

        // @DeletableField — boolean true or a discriminant string.
        if let Some(del_val) = present(obj_get(col, "deletable")) {
            let dtype = wire_str(del_val).unwrap_or_else(|| "DELETED_AT".to_string());
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_deletable = Some(true);
            reg.deletable_type = Some(dtype);
            reg.nullable = Some(true);
        }

        // @OwnershipEdge
        if let Some(edge) = present(obj_get(col, "ownership_edge")).and_then(wire_str) {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.ownership_edge = Some(edge);
        }

        // @Partition — nullable forced false, partitioning semantics win.
        if present(obj_get(col, "partition"))
            .and_then(wire_bool)
            .unwrap_or(false)
        {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_partition = Some(true);
            reg.nullable = Some(false);
        }

        // @Retention
        if let Some(duration) = present(obj_get(col, "retention")).and_then(wire_str) {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.is_retention = Some(true);
            reg.retention_duration = Some(duration);
        }

        // @Index (property membership)
        if present(obj_get(col, "index"))
            .and_then(wire_bool)
            .unwrap_or(false)
        {
            let reg = touch_column(&mut spec.columns, &prop);
            reg.index_opts = Some(IndexOpts::default());
        }

        // @ReasonOf — decorator-time: non-empty parent, never self-binding.
        if let Some(reason_val) = present(obj_get(col, "reason_of")) {
            let where_ = format!("FixtureEntity.{prop}");
            let parent = wire_str(reason_val);
            match &parent {
                None => {
                    return type_err(format!(
                        "{where_}: @ReasonOf requires the parent field property name"
                    ));
                }
                Some(p) if p.trim().is_empty() => {
                    return type_err(format!(
                        "{where_}: @ReasonOf requires the parent field property name"
                    ));
                }
                Some(p) if *p == prop => {
                    return type_err(format!(
                        "{where_}: @ReasonOf cannot bind the column to itself"
                    ));
                }
                _ => {}
            }
            let reg = touch_column(&mut spec.columns, &prop);
            reg.reason_of = parent;
        }

        // @ForeignKey — lazy thunk mirror: the synthesized target spec.
        // RS-H6 item 2 — the object form also carries the reference
        // ForeignKeyOptions (column/onDelete/onUpdate/name): additive wire
        // keys, absent in every golden fixture — the measured surface is
        // unchanged, the macro-authored path needs the full vocabulary.
        if let Some(fk_val) = present(obj_get(col, "foreign_key")) {
            let (table, partitioned, no_key) = if let Some(t) = wire_str(fk_val) {
                (t, false, false)
            } else {
                (
                    present(obj_get(fk_val, "table"))
                        .and_then(wire_str)
                        .unwrap_or_default(),
                    present(obj_get(fk_val, "target_partitioned"))
                        .and_then(wire_bool)
                        .unwrap_or(false),
                    present(obj_get(fk_val, "target_no_key"))
                        .and_then(wire_bool)
                        .unwrap_or(false),
                )
            };
            let fk_column = if wire_str(fk_val).is_some() {
                None
            } else {
                present(obj_get(fk_val, "column")).and_then(wire_str)
            };
            let fk_on_delete = if wire_str(fk_val).is_some() {
                None
            } else {
                present(obj_get(fk_val, "on_delete")).and_then(wire_str)
            };
            let fk_on_update = if wire_str(fk_val).is_some() {
                None
            } else {
                present(obj_get(fk_val, "on_update")).and_then(wire_str)
            };
            let fk_name = if wire_str(fk_val).is_some() {
                None
            } else {
                present(obj_get(fk_val, "name")).and_then(wire_str)
            };
            let target = materialize_fk_target(&table, &schema, partitioned, no_key);
            let reg = touch_column(&mut spec.columns, &prop);
            reg.foreign_key = Some(ForeignKeyReg {
                target,
                column: fk_column,
                on_delete: fk_on_delete,
                on_update: fk_on_update,
                name: fk_name,
            });
        }
    }

    // @Relation — the facet travels as property keys; resolution to sql
    // names is the derivation's job, exactly like the reference
    // (entity-decorators.ts:2203-2222). Additive wire key, absent in every
    // golden fixture.
    if let Some(rel_val) = present(obj_get(doc, "relation")) {
        let parent = present(obj_get(rel_val, "parent_field"))
            .and_then(wire_str)
            .unwrap_or_default();
        let child = present(obj_get(rel_val, "child_field"))
            .and_then(wire_str)
            .unwrap_or_default();
        if parent.is_empty() || child.is_empty() {
            return type_err(
                "@Relation requires parent_field and child_field — an edge needs two distinct ends",
            );
        }
        spec.relation = Some(RelationSpec {
            parent_field: parent,
            child_field: child,
            type_field: present(obj_get(rel_val, "type_field")).and_then(wire_str),
            hierarchical: present(obj_get(rel_val, "hierarchical"))
                .and_then(wire_bool)
                .unwrap_or(false),
        });
    }

    // class-level @UniqueIndex specs
    if let Some(uq_arr) = obj_get(doc, "unique_indexes").and_then(Value::as_array) {
        for uq in uq_arr {
            let name = present(obj_get(uq, "name"))
                .and_then(wire_str)
                .unwrap_or_default();
            if name.is_empty() {
                return type_err("@UniqueIndex requires a name");
            }
            let entry = UniqueIndexSpec {
                name: name.clone(),
                where_clause: present(obj_get(uq, "where")).and_then(wire_str),
                alive_only: present(obj_get(uq, "alive_only")).and_then(wire_bool),
                nulls_not_distinct: present(obj_get(uq, "nulls_not_distinct")).and_then(wire_bool),
            };
            spec.unique_indexes.insert(name, entry);
        }
    }

    // class-level @Index specs
    if let Some(ix_arr) = obj_get(doc, "index_specs").and_then(Value::as_array) {
        for ix in ix_arr {
            let name = present(obj_get(ix, "name"))
                .and_then(wire_str)
                .unwrap_or_default();
            if name.is_empty() {
                return type_err("@Index spec requires a name");
            }
            let mut members = Vec::new();
            if let Some(cols) = obj_get(ix, "columns").and_then(Value::as_array) {
                for c in cols {
                    // members are plain column-name strings or spec objects —
                    // the reference accepts both shapes.
                    if let Some(plain) = c.as_str() {
                        members.push(ClassIndexMember {
                            name: plain.to_string(),
                            sort: None,
                            nulls: None,
                        });
                    } else {
                        members.push(ClassIndexMember {
                            name: present(obj_get(c, "name"))
                                .and_then(wire_str)
                                .unwrap_or_default(),
                            sort: present(obj_get(c, "sort")).and_then(wire_str),
                            nulls: present(obj_get(c, "nulls")).and_then(wire_str),
                        });
                    }
                }
            }
            spec.index_specs.insert(
                name.clone(),
                ClassIndexSpec {
                    name,
                    columns: members,
                    where_clause: present(obj_get(ix, "where")).and_then(wire_str),
                    using: present(obj_get(ix, "using")).and_then(wire_str),
                    opclass: present(obj_get(ix, "opclass")).and_then(wire_str),
                },
            );
        }
    }

    // @PartitionChildOf
    if let Some(pc) = present(obj_get(doc, "partition_child_of")) {
        let parent_table = present(obj_get(pc, "parent_table"))
            .and_then(wire_str)
            .unwrap_or_default();
        let not_entity = present(obj_get(pc, "parent_not_entity"))
            .and_then(wire_bool)
            .unwrap_or(false);
        let parent = materialize_child_of_parent(&parent_table, &schema, not_entity);
        spec.partition_child_of = Some(PartitionChildOfSpec {
            parent,
            ref_prop: present(obj_get(pc, "ref"))
                .and_then(wire_str)
                .unwrap_or_default(),
            parent_ref: present(obj_get(pc, "parent_ref")).and_then(wire_str),
        });
    }

    if present(obj_get(doc, "audit_trail"))
        .and_then(wire_bool)
        .unwrap_or(false)
    {
        spec.audit_trail = true;
    }

    if let Some(events_val) = obj_get(doc, "events") {
        spec.events = match events_val {
            Value::Bool(false) => EventsSpec::OptOut,
            Value::Object(_) => {
                let except = obj_get(events_val, "except")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                EventsSpec::Except(except)
            }
            _ => EventsSpec::Absent,
        };
    }

    Ok(spec)
}

/// Wire-integral — step/start arrive as decimal strings per the fixture
/// contract (the bigint role is explicit), or as ext-json bigint/number.
/// Strings parse only on the exact `-?\d+` shape — mirror of the python
/// `int(step) if isinstance(step, str) and step.lstrip("-").isdigit()`.
fn wire_integral(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    match v {
        Value::Str(s) => {
            let t = s.as_str();
            let body = t.strip_prefix('-').unwrap_or(t);
            if !body.is_empty() && body.chars().all(|c| c.is_ascii_digit()) {
                t.parse::<i64>().ok()
            } else {
                None
            }
        }
        Value::BigInt(b) => b.to_string().parse::<i64>().ok(),
        Value::Number(n) if n.fract() == 0.0 => Some(*n as i64),
        _ => None,
    }
}

// ─── the derivation machine — getEntityPersistenceMeta mirror ──────────────

const WHERE_KEYWORDS: [&str; 35] = [
    "and",
    "or",
    "not",
    "is",
    "null",
    "true",
    "false",
    "in",
    "exists",
    "between",
    "like",
    "ilike",
    "similar",
    "to",
    "case",
    "when",
    "then",
    "else",
    "end",
    "distinct",
    "all",
    "any",
    "some",
    "array",
    "now",
    "current_setting",
    "current_date",
    "current_timestamp",
    "coalesce",
    "nullif",
    "cast",
    "count",
    "lower",
    "upper",
    "length",
];

/// Identifiers of a SQL where-clause — `\b[a-z_][a-z0-9_]*\b` case-insensitive,
/// lowercased, in appearance order.
fn where_identifiers(where_clause: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = where_clause.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if (c.is_ascii_alphabetic() || c == '_') && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let start = i;
            while i < bytes.len() && is_word_byte(bytes[i]) {
                i += 1;
            }
            out.push(where_clause[start..i].to_lowercase());
        } else {
            i += 1;
        }
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    (b as char).is_ascii_alphanumeric() || b == b'_'
}

/// Mirror of collectUniqueMemberGroups — named memberships grouped by index
/// name, plus a `__single__:<col>` group per bare-unique column. Groups are
/// name → ordered set of sql names (first-appearance order).
fn collect_unique_member_groups(columns: &OrderedMap<ColumnReg>) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for (_, c) in columns.iter() {
        if !c.is_unique {
            continue;
        }
        if let Some(uniques) = &c.uniques {
            for u in uniques {
                push_to_group(&mut groups, &u.name, &c.sql_name);
            }
        } else {
            push_to_group(
                &mut groups,
                &format!("__single__:{}", c.sql_name),
                &c.sql_name,
            );
        }
    }
    groups
}

fn push_to_group(groups: &mut Vec<(String, Vec<String>)>, name: &str, col: &str) {
    if let Some((_, members)) = groups.iter_mut().find(|(n, _)| n == name) {
        if !members.contains(&col.to_string()) {
            members.push(col.to_string());
        }
    } else {
        groups.push((name.to_string(), vec![col.to_string()]));
    }
}

fn entry_pair(key: &str, value: Value) -> (String, Value) {
    (key.to_string(), value)
}

fn str_or_null(v: &Option<String>) -> Value {
    match v {
        Some(s) => Value::string(s.clone()),
        None => Value::Null,
    }
}

#[derive(Clone)]
struct DerivedColumn {
    inferred_pg_type: String,
    nullable: bool,
}

struct IndexGroupAcc {
    cols: Vec<IndexColAcc>,
    using: String,
    opclass: Option<String>,
    where_clause: Option<String>,
}

#[derive(Clone)]
struct IndexColAcc {
    sql_name: String,
    order: f64,
    sort: Option<String>,
    nulls: Option<String>,
}

/// The property key owning a sql name — error text uses the property form.
fn prop_key_of(spec: &EntitySpec, sql_name: &str) -> String {
    spec.columns
        .iter()
        .find(|(_, c)| c.sql_name == sql_name)
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| sql_name.to_string())
}

/// The facet vocabulary for SequenceField/IanaOf/ReasonOf refusal text —
/// evaluation order is contract: ref, foreignKey, key, partition, retention,
/// auditable, deletable, clone.
fn facet_of(reg: &ColumnReg) -> Option<&'static str> {
    if reg.ref_entity.is_some() {
        return Some("ref");
    }
    if reg.foreign_key.is_some() {
        return Some("foreignKey");
    }
    if reg.is_key {
        return Some("key");
    }
    if reg.is_partition == Some(true) {
        return Some("partition");
    }
    if reg.is_retention == Some(true) {
        return Some("retention");
    }
    if reg.is_auditable == Some(true) {
        return Some("auditable");
    }
    if reg.is_deletable == Some(true) {
        return Some("deletable");
    }
    if reg.is_clone == Some(true) {
        return Some("clone");
    }
    None
}

/// The writeMode facet chain is a DIFFERENT vocabulary — no ref/foreignKey
/// head (a write lifecycle on those columns is not refused by this gate):
/// key, partition, retention, auditable, deletable, clone, sequence-bound.
fn facet_of_write_mode(reg: &ColumnReg) -> Option<&'static str> {
    if reg.is_key {
        return Some("key");
    }
    if reg.is_partition == Some(true) {
        return Some("partition");
    }
    if reg.is_retention == Some(true) {
        return Some("retention");
    }
    if reg.is_auditable == Some(true) {
        return Some("auditable");
    }
    if reg.is_deletable == Some(true) {
        return Some("deletable");
    }
    if reg.is_clone == Some(true) {
        return Some("clone");
    }
    if reg.seq_bound.is_some() {
        return Some("sequence-bound");
    }
    None
}

pub fn derive_persistence_meta(spec: &EntitySpec) -> Result<Value, DeriveError> {
    let effective_schema = if spec.table_schema.is_empty() {
        "public".to_string()
    } else {
        spec.table_schema.clone()
    };
    let table_name = spec.table_name.clone();
    let entity_class_name = spec.class_name.clone();

    let mut columns: OrderedMap<Value> = OrderedMap::new();
    let mut derived_regs: OrderedMap<DerivedColumn> = OrderedMap::new();

    for (prop_key, reg) in spec.columns.iter() {
        let property_key = prop_key.clone();

        // semantic defaultSql pins — audit facts carry their stamps.
        let mut default_sql = reg.default_sql.clone();
        if default_sql.is_none()
            && let Some(at) = &reg.auditable_type
        {
            default_sql = Some(match at.as_str() {
                "CREATED_AT" | "UPDATED_AT" => "clock_timestamp()".to_string(),
                "CREATED_BY" | "UPDATED_BY" => "'system'".to_string(),
                "VERSION" => "1".to_string(),
                _ => continue,
            });
        }

        let hints = TypeHints {
            property_key: &property_key,
            explicit_pg_type: reg.pg_type.as_deref(),
            length: reg.length,
            precision: reg.precision,
            scale: reg.scale,
            auditable_type: reg.auditable_type.as_deref(),
            deletable_type: reg.deletable_type.as_deref(),
            synchronizable_type: None,
            is_key: reg.is_key,
            key_generated: reg.key_generated.as_deref(),
            js_type: reg.js_type.as_deref(),
        };
        let inferred = infer_pg_type(&hints)?;

        if default_sql.is_none()
            && inferred == "uuid"
            && (reg.is_key || (reg.is_unique && reg.uniques.is_none()))
        {
            default_sql = Some(COLUMN_DEFAULT_UUID_V7.to_string());
        }

        let use_identity = reg.is_key
            && reg.key_generated.as_deref().unwrap_or("identity") == "identity"
            && matches!(inferred.as_str(), "int2" | "int4" | "int8");

        let mut entry: Vec<(String, Value)> = vec![
            entry_pair("propertyKey", Value::string(property_key.clone())),
            entry_pair("sqlName", Value::string(reg.sql_name.clone())),
            entry_pair("isKey", Value::Bool(reg.is_key)),
            entry_pair("isUnique", Value::Bool(reg.is_unique)),
            entry_pair("inferredPgType", Value::string(inferred.clone())),
            entry_pair("usePostgresIdentity", Value::Bool(use_identity)),
        ];
        if let Some(uniques) = &reg.uniques {
            entry.push(entry_pair(
                "uniques",
                Value::Array(
                    uniques
                        .iter()
                        .map(|u| {
                            Value::object([
                                entry_pair("name", Value::string(u.name.clone())),
                                entry_pair("order", Value::Number(u.order)),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        if let Some(pgt) = &reg.pg_type {
            entry.push(entry_pair("pgType", Value::string(pgt.clone())));
        }
        entry.push(entry_pair(
            "nullable",
            Value::Bool(reg.nullable.unwrap_or(false)),
        ));
        if reg.nullable_authored.is_some() {
            entry.push(entry_pair("nullableAuthored", Value::Bool(true)));
        }
        if let Some(ds) = &default_sql {
            entry.push(entry_pair("defaultSql", Value::string(ds.clone())));
        }
        if let Some(v) = reg.length {
            entry.push(entry_pair("length", Value::Number(v)));
        }
        if let Some(v) = reg.precision {
            entry.push(entry_pair("precision", Value::Number(v)));
        }
        if let Some(v) = reg.scale {
            entry.push(entry_pair("scale", Value::Number(v)));
        }
        if let Some(v) = &reg.js_type {
            entry.push(entry_pair("jsType", Value::string(v.clone())));
        }
        if let Some(v) = reg.is_auditable {
            entry.push(entry_pair("isAuditable", Value::Bool(v)));
        }
        if let Some(v) = &reg.auditable_type {
            entry.push(entry_pair("auditableType", Value::string(v.clone())));
        }
        if let Some(v) = reg.is_deletable {
            entry.push(entry_pair("isDeletable", Value::Bool(v)));
        }
        if let Some(v) = &reg.deletable_type {
            entry.push(entry_pair("deletableType", Value::string(v.clone())));
        }
        if let Some(v) = reg.is_clone {
            entry.push(entry_pair("isClone", Value::Bool(v)));
        }
        if let Some(v) = &reg.clone_type {
            entry.push(entry_pair("cloneType", Value::string(v.clone())));
        }
        if let Some(v) = &reg.ref_entity {
            entry.push(entry_pair("refEntity", Value::string(v.clone())));
        }

        if let Some(seq) = &reg.seq_bound {
            let facet = facet_of(reg);
            if let Some(f) = facet {
                return type_err(format!(
                    "{entity_class_name}.{property_key}: @SequenceField on a {f} column — seq-bound columns are plain business text columns"
                ));
            }
            if inferred != "text" && !inferred.starts_with("varchar") {
                return type_err(format!(
                    "{entity_class_name}.{property_key}: @SequenceField requires text/varchar storage, got \"{inferred}\""
                ));
            }
            let bound_name = format!("{table_name}.{}", reg.sql_name);
            let mut seq_obj: Vec<(String, Value)> = vec![
                entry_pair("pattern", Value::string(seq.pattern.clone())),
                entry_pair("step", Value::bigint(seq.step)),
                entry_pair("start", Value::bigint(seq.start)),
            ];
            if let Some(tz) = &seq.tz {
                seq_obj.push(entry_pair("tz", Value::string(tz.clone())));
            }
            seq_obj.push(entry_pair("name", Value::string(bound_name.clone())));
            seq_obj.push(entry_pair(
                "uuid",
                Value::string(sequence_bound_uuid(&bound_name)),
            ));
            entry.push(entry_pair("seqBound", Value::object(seq_obj)));
        }

        if let Some(wm) = &reg.write_mode {
            let facet = facet_of_write_mode(reg);
            if let Some(f) = facet {
                return type_err(format!(
                    "{entity_class_name}.{property_key}: writeMode:\"{wm}\" on a {f} column — write lifecycles are user-write contracts on plain business columns"
                ));
            }
            entry.push(entry_pair("writeMode", Value::string(wm.clone())));
        }

        if let Some(v) = reg.is_partition {
            entry.push(entry_pair("isPartition", Value::Bool(v)));
            if v {
                let mut popts: Vec<(String, Value)> = Vec::new();
                if let Some(i) = &reg.partition_opts.interval {
                    popts.push(entry_pair("interval", Value::string(i.clone())));
                }
                if let Some(k) = reg.partition_opts.keep_table {
                    popts.push(entry_pair("keepTable", Value::Bool(k)));
                }
                if let Some(p) = reg.partition_opts.premake {
                    popts.push(entry_pair("premake", Value::Number(p)));
                }
                entry.push(entry_pair("partitionOpts", Value::object(popts)));
            }
        }
        if let Some(v) = reg.is_retention {
            entry.push(entry_pair("isRetention", Value::Bool(v)));
            if v && let Some(d) = &reg.retention_duration {
                entry.push(entry_pair(
                    "retentionOpts",
                    Value::object([entry_pair("duration", Value::string(d.clone()))]),
                ));
            }
        }

        if reg.field_secured {
            entry.push(entry_pair("fieldSecured", Value::Bool(true)));
            if reg.secured_hot {
                entry.push(entry_pair("securedHot", Value::Bool(true)));
            }
            if reg.personal_data {
                entry.push(entry_pair("personalData", Value::Bool(true)));
            }
            if reg.is_unique && !reg.secured_hot {
                return js_err(format!(
                    "entity: column \"{}\" combines @Unique() + @FieldSecured() without hot — uniqueness enforcement requires the RAM query plane; declare @FieldSecured({{ hot: true }}) or drop @Unique()",
                    reg.sql_name
                ));
            }
        }

        if let Some(v) = &reg.ownership_edge {
            entry.push(entry_pair("ownershipEdge", Value::string(v.clone())));
        }

        derived_regs.insert(
            reg.sql_name.clone(),
            DerivedColumn {
                inferred_pg_type: inferred.clone(),
                nullable: reg.nullable.unwrap_or(false),
            },
        );
        columns.insert(reg.sql_name.clone(), Value::object(entry));
    }

    // ── FLE anonymize capability auto-derivation ──
    let has_secured = spec.columns.iter().any(|(_, c)| c.field_secured);
    if has_secured && !columns.contains("anonymized_at") {
        columns.insert(
            "anonymized_at",
            Value::object([
                entry_pair("propertyKey", Value::string("anonymized_at")),
                entry_pair("sqlName", Value::string("anonymized_at")),
                entry_pair("isKey", Value::Bool(false)),
                entry_pair("isUnique", Value::Bool(false)),
                entry_pair("inferredPgType", Value::string("timestamptz")),
                entry_pair("usePostgresIdentity", Value::Bool(false)),
                entry_pair("nullable", Value::Bool(true)),
                entry_pair("writeMode", Value::string("once")),
                entry_pair("jsType", Value::string("instant")),
            ]),
        );
        derived_regs.insert(
            "anonymized_at",
            DerivedColumn {
                inferred_pg_type: "timestamptz".to_string(),
                nullable: true,
            },
        );
    }

    // ── @IanaOf resolution ──
    let mut iana_bound_instants: Vec<(String, String)> = Vec::new();
    for (prop_key, reg) in spec.columns.iter() {
        let Some(partner_prop) = reg.iana_of.clone() else {
            continue;
        };
        let property_key = prop_key.clone();
        let where_ = format!("{entity_class_name}.{property_key}");
        if reg.seq_bound.is_some() {
            return type_err(format!(
                "{where_}: @IanaOf cannot combine with @SequenceField — a column is either sequence-generated or a user-picked zone, never both"
            ));
        }
        if let Some(f) = facet_of(reg) {
            return type_err(format!(
                "{where_}: @IanaOf on a {f} column — iana-partner columns are plain business text columns"
            ));
        }
        let entry_type = derived_regs
            .get(&reg.sql_name)
            .map(|d| d.inferred_pg_type.clone())
            .unwrap_or_default();
        if entry_type != "text" && !entry_type.starts_with("varchar") {
            return type_err(format!(
                "{where_}: @IanaOf requires text/varchar storage, got \"{entry_type}\""
            ));
        }
        let Some(partner_reg) = spec.columns.get(&partner_prop) else {
            return type_err(format!(
                "{where_}: @IanaOf(\"{partner_prop}\") names no column on the entity class — the partner is referenced by its class property name"
            ));
        };
        let partner_type = derived_regs
            .get(&partner_reg.sql_name)
            .map(|d| d.inferred_pg_type.clone())
            .unwrap_or_default();
        if !partner_type.starts_with("timestamptz") {
            return type_err(format!(
                "{where_}: @IanaOf partner \"{partner_prop}\" must be a timestamptz instant column, got \"{partner_type}\" — a wall-clock pick resolves to a UTC instant"
            ));
        }
        if let Some((_, existing)) = iana_bound_instants
            .iter()
            .find(|(k, _)| *k == partner_reg.sql_name)
        {
            return type_err(format!(
                "{where_}: instant column \"{}\" is already bound to IANA column \"{existing}\" — one zone partner per instant",
                partner_reg.sql_name
            ));
        }
        iana_bound_instants.push((partner_reg.sql_name.clone(), reg.sql_name.clone()));
        if let Some(Value::Object(obj)) = columns.get_mut(&reg.sql_name) {
            obj.insert(
                "ianaOf".to_string(),
                Value::string(partner_reg.sql_name.clone()),
            );
        }
    }

    // ── @ReasonOf resolution ──
    let mut reason_bound_fields: Vec<(String, String)> = Vec::new();
    for (prop_key, reg) in spec.columns.iter() {
        let Some(parent_prop) = reg.reason_of.clone() else {
            continue;
        };
        let property_key = prop_key.clone();
        let where_ = format!("{entity_class_name}.{property_key}");
        if reg.seq_bound.is_some() {
            return type_err(format!(
                "{where_}: @ReasonOf cannot combine with @SequenceField — a column is either sequence-generated or a user-captured reason, never both"
            ));
        }
        if let Some(f) = facet_of(reg) {
            return type_err(format!(
                "{where_}: @ReasonOf on a {f} column — reason columns are plain business text columns"
            ));
        }
        let derived = derived_regs.get(&reg.sql_name).cloned();
        let entry_type = derived
            .as_ref()
            .map(|d| d.inferred_pg_type.clone())
            .unwrap_or_default();
        if entry_type != "text" && !entry_type.starts_with("varchar") {
            return type_err(format!(
                "{where_}: @ReasonOf requires text/varchar storage, got \"{entry_type}\" — the column persists the vocabulary row label_key verbatim"
            ));
        }
        if derived.as_ref().map(|d| d.nullable) != Some(true) {
            return type_err(format!(
                "{where_}: @ReasonOf requires a nullable column — the reason is empty until the first change of the parent field"
            ));
        }
        let Some(parent_reg) = spec.columns.get(&parent_prop) else {
            return type_err(format!(
                "{where_}: @ReasonOf(\"{parent_prop}\") names no column on the entity class — the parent field is referenced by its class property name"
            ));
        };
        if let Some((_, existing)) = reason_bound_fields
            .iter()
            .find(|(k, _)| *k == parent_reg.sql_name)
        {
            return type_err(format!(
                "{where_}: field \"{}\" is already bound to reason column \"{existing}\" — one reason column per parent field",
                parent_reg.sql_name
            ));
        }
        reason_bound_fields.push((parent_reg.sql_name.clone(), reg.sql_name.clone()));
        if let Some(Value::Object(obj)) = columns.get_mut(&reg.sql_name) {
            obj.insert(
                "reasonOf".to_string(),
                Value::string(parent_reg.sql_name.clone()),
            );
        }
    }

    // ── @Calculated resolution ──
    let mut calculated: OrderedMap<Value> = OrderedMap::new();
    for (prop_key, creg) in spec.calculated.iter() {
        if spec.columns.contains(prop_key) {
            return type_err(format!(
                "{entity_class_name}.{prop_key}: @Calculated property is also registered as a physical column — remove the conflicting @Column/@Key/@Unique (or @IsNotColumn-style) registration"
            ));
        }
        calculated.insert(
            creg.sql_name.clone(),
            Value::object([
                entry_pair("propertyKey", Value::string(prop_key.clone())),
                entry_pair("sqlName", Value::string(creg.sql_name.clone())),
                entry_pair("expr", Value::string(creg.expr.clone())),
                entry_pair("pgType", str_or_null(&creg.pg_type)),
                entry_pair(
                    "nullable",
                    creg.nullable.map(Value::Bool).unwrap_or(Value::Null),
                ),
            ]),
        );
    }

    // ── @Partition resolution + validation ──
    let partition_cols: Vec<&ColumnReg> = spec
        .columns
        .iter()
        .map(|(_, c)| c)
        .filter(|c| c.is_partition == Some(true))
        .collect();
    let mut partition: Option<Vec<(String, Value)>> = None;
    if partition_cols.len() > 1 {
        let names = partition_cols
            .iter()
            .map(|c| c.sql_name.clone())
            .collect::<Vec<_>>()
            .join(", ");
        return type_err(format!(
            "{entity_class_name}: multiple @PartitionField columns ({names}) — exactly one is allowed"
        ));
    }
    if let Some(pc) = partition_cols.first() {
        if pc.nullable != Some(false) {
            return type_err(format!(
                "{entity_class_name}.{}: @PartitionField column must be NOT NULL (RANGE partition keys cannot be null)",
                prop_key_of(spec, &pc.sql_name)
            ));
        }
        let t = pc.pg_type.clone().unwrap_or_default().to_lowercase();
        if !t.is_empty() && !(t.starts_with("date") || t.starts_with("timestamp")) {
            return type_err(format!(
                "{entity_class_name}.{}: @PartitionField column must be date/timestamp/timestamptz (RANGE-time axis), got \"{}\"",
                prop_key_of(spec, &pc.sql_name),
                pc.pg_type.clone().unwrap_or_default()
            ));
        }
        let groups = collect_unique_member_groups(&spec.columns);
        for (group, cols) in &groups {
            if !cols.contains(&pc.sql_name) {
                let suggestion = if *group == format!("__single__:{}", pc.sql_name) {
                    format!("{table_name}_uq")
                } else {
                    group.clone()
                };
                let mut sorted_cols = cols.clone();
                sorted_cols.sort();
                return type_err(format!(
                    "{entity_class_name}: unique constraint \"{group}\" ({}) does not include the partition key \"{}\" — PostgreSQL rejects partitioned tables whose unique constraints lack the partition column. Add @PartitionField's column to the @Unique group (e.g. @Unique(\"{suggestion}\", 1)).",
                    sorted_cols.join(", "),
                    pc.sql_name
                ));
            }
        }
        let mut pobj: Vec<(String, Value)> = vec![
            entry_pair("column", Value::string(pc.sql_name.clone())),
            entry_pair(
                "interval",
                Value::string(
                    pc.partition_opts
                        .interval
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "1 month".to_string()),
                ),
            ),
            entry_pair(
                "keepTable",
                Value::Bool(pc.partition_opts.keep_table.unwrap_or(false)),
            ),
        ];
        if let Some(premake) = pc.partition_opts.premake {
            pobj.push(entry_pair("premake", Value::Number(premake)));
        }
        partition = Some(pobj);
    }

    // ── @Retention resolution + validation ──
    let retention_cols: Vec<&ColumnReg> = spec
        .columns
        .iter()
        .map(|(_, c)| c)
        .filter(|c| c.is_retention == Some(true))
        .collect();
    let mut retention: Option<Vec<(String, Value)>> = None;
    if retention_cols.len() > 1 {
        let names = retention_cols
            .iter()
            .map(|c| c.sql_name.clone())
            .collect::<Vec<_>>()
            .join(", ");
        return type_err(format!(
            "{entity_class_name}: multiple @Retention columns ({names}) — exactly one is allowed"
        ));
    }
    if let Some(rc) = retention_cols.first() {
        let t = rc.pg_type.clone().unwrap_or_default().to_lowercase();
        if !t.is_empty() && !(t.starts_with("date") || t.starts_with("timestamp")) {
            return type_err(format!(
                "{entity_class_name}.{}: @Retention column must be date/timestamp/timestamptz (expiry is a time axis), got \"{}\"",
                prop_key_of(spec, &rc.sql_name),
                rc.pg_type.clone().unwrap_or_default()
            ));
        }
        if let Some(p) = &partition {
            let pcol = p
                .iter()
                .find(|(k, _)| k == "column")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("");
            if pcol != rc.sql_name {
                return type_err(format!(
                    "{entity_class_name}: @Retention must sit on the @Partition column \"{pcol}\" — retention drops aged partitions, got \"{}\"",
                    rc.sql_name
                ));
            }
        }
        retention = Some(vec![
            entry_pair("column", Value::string(rc.sql_name.clone())),
            entry_pair(
                "duration",
                Value::string(rc.retention_duration.clone().unwrap_or_default()),
            ),
        ]);
    }

    // ── @PartitionChildOf resolution ──
    let mut partition_child_of: Option<Vec<(String, Value)>> = None;
    if let Some(child_of) = &spec.partition_child_of {
        let Some(ref_reg) = spec.columns.get(&child_of.ref_prop) else {
            return type_err(format!(
                "{entity_class_name}: @PartitionChildOf ref \"{}\" is not a column of this entity",
                child_of.ref_prop
            ));
        };
        let parent = &child_of.parent;
        if !parent.is_entity {
            return type_err(format!(
                "{entity_class_name}: @PartitionChildOf parent must be an @Entity class"
            ));
        }
        let parent_ref_key = child_of
            .parent_ref
            .clone()
            .unwrap_or_else(|| "uuid".to_string());
        let Some(parent_ref_reg) = parent.columns.get(&parent_ref_key) else {
            return type_err(format!(
                "{entity_class_name}: @PartitionChildOf parentRef \"{parent_ref_key}\" is not a column of the parent entity"
            ));
        };
        partition_child_of = Some(vec![
            entry_pair("parentTable", Value::string(parent.table_name.clone())),
            entry_pair(
                "parentSchema",
                Value::string(if parent.table_schema.is_empty() {
                    effective_schema.clone()
                } else {
                    parent.table_schema.clone()
                }),
            ),
            entry_pair("refColumn", Value::string(ref_reg.sql_name.clone())),
            entry_pair(
                "parentRefColumn",
                Value::string(parent_ref_reg.sql_name.clone()),
            ),
        ]);
    }

    // ── @Index resolution: property-level groups ──
    let mut index_groups: Vec<(String, IndexGroupAcc)> = Vec::new();
    for (_, reg) in spec.columns.iter() {
        let Some(o) = &reg.index_opts else { continue };
        let name = o
            .name
            .clone()
            .unwrap_or_else(|| format!("{table_name}_{}_idx", reg.sql_name));
        if !index_groups.iter().any(|(n, _)| *n == name) {
            index_groups.push((
                name.clone(),
                IndexGroupAcc {
                    cols: Vec::new(),
                    using: o.using.clone().unwrap_or_else(|| "btree".to_string()),
                    opclass: o.opclass.clone(),
                    where_clause: o.where_clause.clone(),
                },
            ));
        }
        let g = &mut index_groups.iter_mut().find(|(n, _)| *n == name).unwrap().1;
        let inconsistent = (o.using.is_some() && o.using.as_deref() != Some(g.using.as_str()))
            || (o.opclass.is_some() && o.opclass != g.opclass)
            || (o.where_clause.is_some() && o.where_clause != g.where_clause);
        if inconsistent {
            return type_err(format!(
                "{entity_class_name}.{}: @Index group \"{name}\" has inconsistent using/opclass/where/with across its columns — declare them identically on every member",
                reg.sql_name
            ));
        }
        if let Some(u) = &o.using {
            g.using = u.clone();
        }
        if o.opclass.is_some() {
            g.opclass = o.opclass.clone();
        }
        if o.where_clause.is_some() {
            g.where_clause = o.where_clause.clone();
        }
        g.cols.push(IndexColAcc {
            sql_name: reg.sql_name.clone(),
            order: o.order.unwrap_or(0.0),
            sort: o.sort.clone(),
            nulls: o.nulls.clone(),
        });
    }

    let mut indexes: Vec<Value> = Vec::new();
    for (name, g) in &index_groups {
        let mut cols = g.cols.clone();
        cols.sort_by(|a, b| {
            a.order
                .partial_cmp(&b.order)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.sql_name.cmp(&b.sql_name))
        });
        let mut idx: Vec<(String, Value)> = vec![
            entry_pair("name", Value::string(name.clone())),
            entry_pair(
                "columns",
                Value::Array(
                    cols.iter()
                        .map(|c| Value::string(c.sql_name.clone()))
                        .collect(),
                ),
            ),
            entry_pair("using", Value::string(g.using.clone())),
        ];
        if let Some(op) = &g.opclass {
            idx.push(entry_pair("opclass", Value::string(op.clone())));
        }
        if let Some(w) = &g.where_clause {
            idx.push(entry_pair("where", Value::string(w.clone())));
        }
        if cols.iter().any(|c| c.sort.is_some()) {
            idx.push(entry_pair(
                "sort",
                Value::Array(
                    cols.iter()
                        .map(|c| Value::string(c.sort.clone().unwrap_or_else(|| "asc".to_string())))
                        .collect(),
                ),
            ));
        }
        if cols.iter().any(|c| c.nulls.is_some()) {
            idx.push(entry_pair(
                "nulls",
                Value::Array(
                    cols.iter()
                        .map(|c| {
                            Value::string(c.nulls.clone().unwrap_or_else(|| {
                                if c.sort.clone().unwrap_or_else(|| "asc".to_string()) == "desc" {
                                    "first".to_string()
                                } else {
                                    "last".to_string()
                                }
                            }))
                        })
                        .collect(),
                ),
            ));
        }
        indexes.push(Value::object(idx));
    }

    // ── class-level @Index specs ──
    if !spec.index_specs.is_empty() {
        let column_names: Vec<String> = columns.keys().cloned().collect();
        for (_, ispec) in spec.index_specs.iter() {
            if index_groups.iter().any(|(n, _)| *n == ispec.name) {
                return type_err(format!(
                    "{entity_class_name}: @Index spec \"{}\" collides with a property-level @Index group — one index is owned by either a class spec or column members, not both",
                    ispec.name
                ));
            }
            let mut cols: Vec<IndexColAcc> = Vec::new();
            for member in &ispec.columns {
                let Some(reg) = spec.columns.get(&member.name) else {
                    return type_err(format!(
                        "{entity_class_name}: @Index spec \"{}\" column \"{}\" is not a column of the entity",
                        ispec.name, member.name
                    ));
                };
                cols.push(IndexColAcc {
                    sql_name: reg.sql_name.clone(),
                    order: 0.0,
                    sort: member.sort.clone(),
                    nulls: member.nulls.clone(),
                });
            }
            if let Some(w) = &ispec.where_clause {
                let ids = where_identifiers(w);
                let mut unknown: Vec<String> = Vec::new();
                for i in &ids {
                    if !WHERE_KEYWORDS.contains(&i.as_str())
                        && !column_names.contains(i)
                        && !unknown.contains(i)
                    {
                        unknown.push(i.clone());
                    }
                }
                if !unknown.is_empty() {
                    return type_err(format!(
                        "{entity_class_name}: @Index spec \"{}\".where references column(s) not on the entity: {}",
                        ispec.name,
                        unknown.join(", ")
                    ));
                }
            }
            let mut idx: Vec<(String, Value)> = vec![
                entry_pair("name", Value::string(ispec.name.clone())),
                entry_pair(
                    "columns",
                    Value::Array(
                        cols.iter()
                            .map(|c| Value::string(c.sql_name.clone()))
                            .collect(),
                    ),
                ),
                entry_pair(
                    "using",
                    Value::string(ispec.using.clone().unwrap_or_else(|| "btree".to_string())),
                ),
            ];
            if let Some(op) = &ispec.opclass {
                idx.push(entry_pair("opclass", Value::string(op.clone())));
            }
            if let Some(w) = &ispec.where_clause {
                idx.push(entry_pair("where", Value::string(w.clone())));
            }
            if cols.iter().any(|c| c.sort.is_some()) {
                idx.push(entry_pair(
                    "sort",
                    Value::Array(
                        cols.iter()
                            .map(|c| {
                                Value::string(c.sort.clone().unwrap_or_else(|| "asc".to_string()))
                            })
                            .collect(),
                    ),
                ));
            }
            if cols.iter().any(|c| c.nulls.is_some()) {
                idx.push(entry_pair(
                    "nulls",
                    Value::Array(
                        cols.iter()
                            .map(|c| {
                                Value::string(c.nulls.clone().unwrap_or_else(|| {
                                    if c.sort.clone().unwrap_or_else(|| "asc".to_string()) == "desc"
                                    {
                                        "first".to_string()
                                    } else {
                                        "last".to_string()
                                    }
                                }))
                            })
                            .collect(),
                    ),
                ));
            }
            indexes.push(Value::object(idx));
        }
    }

    // ── @ForeignKey resolution ──
    let mut foreign_keys: Vec<Value> = Vec::new();
    for (prop_key, reg) in spec.columns.iter() {
        let Some(fk) = &reg.foreign_key else { continue };
        let target = &fk.target;
        if !target.is_entity {
            return type_err(format!(
                "{entity_class_name}.{prop_key}: @ForeignKey target must be an @Entity class (use a lazy thunk: () => TargetEntity)"
            ));
        }
        let target_schema = if target.table_schema.is_empty() {
            effective_schema.clone()
        } else {
            target.table_schema.clone()
        };
        let target_partitioned = target
            .columns
            .iter()
            .any(|(_, r)| r.is_partition == Some(true));
        if target_partitioned {
            return type_err(format!(
                "{entity_class_name}.{prop_key}: @ForeignKey target \"{target_schema}.{}\" is a partitioned table — PostgreSQL requires every referenced unique constraint to include the partition key. Use @PartitionChildOf for partition-scoped children instead.",
                target.table_name
            ));
        }
        let mut ref_sql: Option<String> = None;
        for (_, treg) in target.columns.iter() {
            if let Some(want) = &fk.column {
                if treg.sql_name == *want {
                    ref_sql = Some(treg.sql_name.clone());
                    break;
                }
            } else if treg.is_key {
                ref_sql = Some(treg.sql_name.clone());
                break;
            }
        }
        let Some(ref_column) = ref_sql else {
            let want = match &fk.column {
                Some(c) => format!("\"{c}\""),
                None => "marked @Key()".to_string(),
            };
            return type_err(format!(
                "{entity_class_name}.{prop_key}: @ForeignKey — target has no column {want} to reference"
            ));
        };
        foreign_keys.push(Value::object([
            entry_pair("column", Value::string(reg.sql_name.clone())),
            entry_pair("refSchema", Value::string(target_schema)),
            entry_pair("refTable", Value::string(target.table_name.clone())),
            entry_pair("refColumn", Value::string(ref_column)),
            entry_pair(
                "onDelete",
                Value::string(
                    fk.on_delete
                        .clone()
                        .unwrap_or_else(|| "restrict".to_string()),
                ),
            ),
            entry_pair(
                "onUpdate",
                Value::string(
                    fk.on_update
                        .clone()
                        .unwrap_or_else(|| "no_action".to_string()),
                ),
            ),
            entry_pair(
                "name",
                Value::string(
                    fk.name
                        .clone()
                        .unwrap_or_else(|| format!("{table_name}_{}_fkey", reg.sql_name)),
                ),
            ),
        ]));
    }

    // ── @UniqueIndex merge + construction enforcement ──
    let member_groups = collect_unique_member_groups(&spec.columns);
    let deletable = spec
        .columns
        .iter()
        .any(|(_, c)| c.deletable_type.as_deref() == Some("DELETED_AT"));
    let column_names: Vec<String> = columns.keys().cloned().collect();
    for (name, uspec) in spec.unique_indexes.iter() {
        let members = member_groups
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, m)| m.clone())
            .unwrap_or_default();
        if members.is_empty() {
            return type_err(format!(
                "{entity_class_name}: @UniqueIndex(\"{name}\") declares no member columns — add @Unique(\"{name}\", <order>) on the participating column(s)"
            ));
        }
        if let Some(w) = &uspec.where_clause {
            let has_deleted_at = where_identifiers(w).iter().any(|i| i == "deleted_at");
            if has_deleted_at {
                return type_err(format!(
                    "{entity_class_name}: @UniqueIndex(\"{name}\").where must not reference \"deleted_at\" — declare aliveOnly instead (tombstone semantics live in the option, not the predicate)"
                ));
            }
            let ids = where_identifiers(w);
            let mut unknown: Vec<String> = Vec::new();
            for i in &ids {
                if !WHERE_KEYWORDS.contains(&i.as_str())
                    && !column_names.contains(i)
                    && !unknown.contains(i)
                {
                    unknown.push(i.clone());
                }
            }
            if !unknown.is_empty() {
                return type_err(format!(
                    "{entity_class_name}: @UniqueIndex(\"{name}\").where references column(s) not on the entity: {} — partial-index predicates may only use the table's own columns",
                    unknown.join(", ")
                ));
            }
        }
        if uspec.alive_only == Some(true) && !deletable {
            return type_err(format!(
                "{entity_class_name}: @UniqueIndex(\"{name}\").aliveOnly is only meaningful on Deletable entities (no \"deleted_at\" column to predicate on)"
            ));
        }
    }
    for (_, c) in spec.columns.iter() {
        if let Some(uniques) = &c.uniques {
            for u in uniques {
                if !spec.unique_indexes.contains(&u.name) {
                    let prop = prop_key_of(spec, &c.sql_name);
                    return type_err(format!(
                        "{entity_class_name}.{prop}: @Unique(\"{}\") has no matching class-level @UniqueIndex({{name:\"{}\", …}}) declaration — index options (where/aliveOnly/nullsNotDistinct) are declared once at class level, never per-column",
                        u.name, u.name
                    ));
                }
            }
        }
    }

    // ── output assembly ──
    let columns_value = Value::object(
        columns
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>(),
    );
    let calculated_value = Value::object(
        calculated
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>(),
    );

    let mut out: Vec<(String, Value)> = vec![
        entry_pair("entityClassName", Value::string(entity_class_name)),
        entry_pair("tableSchema", Value::string(effective_schema)),
        entry_pair("tableName", Value::string(table_name)),
        entry_pair("columns", columns_value),
        entry_pair("calculated", calculated_value),
    ];
    if spec.audit_trail {
        out.push(entry_pair("isAuditable", Value::Bool(true)));
    }
    if let Some(p) = partition {
        out.push(entry_pair("partition", Value::object(p)));
    }
    if let Some(r) = retention {
        out.push(entry_pair("retention", Value::object(r)));
    }
    match &spec.events {
        EventsSpec::OptOut => out.push(entry_pair("events", Value::Bool(false))),
        EventsSpec::Except(list) => out.push(entry_pair(
            "events",
            Value::object([entry_pair(
                "except",
                Value::Array(list.iter().map(|s| Value::string(s.clone())).collect()),
            )]),
        )),
        EventsSpec::Absent => {}
    }
    if spec.partition_child_of.is_some()
        && let Some(pco) = partition_child_of
    {
        out.push(entry_pair("partitionChildOf", Value::object(pco)));
    }
    if !spec.unique_indexes.is_empty() {
        out.push(entry_pair(
            "uniqueIndexes",
            Value::Array(
                spec.unique_indexes
                    .iter()
                    .map(|(_, u)| {
                        let mut obj: Vec<(String, Value)> =
                            vec![entry_pair("name", Value::string(u.name.clone()))];
                        if let Some(w) = &u.where_clause {
                            obj.push(entry_pair("where", Value::string(w.clone())));
                        }
                        if let Some(a) = u.alive_only {
                            obj.push(entry_pair("aliveOnly", Value::Bool(a)));
                        }
                        if let Some(n) = u.nulls_not_distinct {
                            obj.push(entry_pair("nullsNotDistinct", Value::Bool(n)));
                        }
                        Value::object(obj)
                    })
                    .collect(),
            ),
        ));
    }
    // ── @Relation derived pair-unique index (RS-H6 item 5) ─────────────
    // Byte-mirror of the reference derivation (entity-decorators.ts:2192-2227):
    // UNIQUE(LEAST(p,c), GREATEST(p,c), type?) rejects exact duplicates and
    // direction-reversed duplicates atomically — a reversed insert is a
    // circular reference, not "the same edge twice", and no check-insert
    // race exists because the guarantee lives in the index itself.
    if let Some(rel) = &spec.relation {
        let ref_sql_for = |prop_key: &str, role: &str| -> Result<String, DeriveError> {
            let reg = spec.columns.get(prop_key);
            match reg {
                Some(r) if r.ref_entity.is_some() => Ok(r.sql_name.clone()),
                _ => type_err(format!(
                    "{}: @Relation {role} \"{prop_key}\" must be a column carrying @Ref — relation ends and the type vocabulary are entity references by definition",
                    spec.class_name
                )),
            }
        };
        let p_sql = ref_sql_for(&rel.parent_field, "parent_field")?;
        let c_sql = ref_sql_for(&rel.child_field, "child_field")?;
        if p_sql == c_sql {
            return type_err(format!(
                "{}: @Relation parent_field and child_field resolve to the same column \"{p_sql}\" — an edge needs two distinct ends",
                spec.class_name
            ));
        }
        let type_columns: Vec<Value> = match &rel.type_field {
            Some(t) => vec![Value::string(ref_sql_for(t, "type_field")?)],
            None => Vec::new(),
        };
        indexes.push(Value::object(vec![
            entry_pair(
                "name",
                Value::string(format!("{}_pair_uq", spec.table_name)),
            ),
            entry_pair(
                "expressions",
                Value::Array(vec![
                    Value::string(format!("LEAST({p_sql}, {c_sql})")),
                    Value::string(format!("GREATEST({p_sql}, {c_sql})")),
                ]),
            ),
            entry_pair("columns", Value::Array(type_columns)),
            entry_pair("using", Value::string("btree")),
            entry_pair("isUnique", Value::Bool(true)),
        ]));
    }

    if !indexes.is_empty() {
        out.push(entry_pair("indexes", Value::Array(indexes)));
    }
    if !foreign_keys.is_empty() {
        out.push(entry_pair("foreignKeys", Value::Array(foreign_keys)));
    }
    Ok(Value::object(out))
}

// ─── the deterministic serializer — serializeMeta mirror ───────────────────
// recursive key-sorting, null-dropping, bigint tagging. Arrays keep order
// (only object keys sort). Nulls never survive — the proven-green python
// mirror drops them and the frozen golden carries none.

pub fn serialize_meta(value: &Value) -> Value {
    match value {
        Value::BigInt(b) => Value::object([
            ("k".to_string(), Value::string("bigint")),
            ("v".to_string(), Value::string(b.to_string())),
        ]),
        Value::Array(arr) => Value::Array(arr.iter().map(serialize_meta).collect()),
        Value::Object(obj) => {
            let mut pairs: Vec<(String, Value)> = Vec::new();
            for (k, v) in obj.iter() {
                if v.is_null() {
                    continue;
                }
                pairs.push((k.to_string(), serialize_meta(v)));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            Value::object(pairs)
        }
        other => other.clone(),
    }
}

/// The derivation outcome exactly as the reference adapter captures it:
/// positive — the serialized persistence meta; refusal — {thrown} with the
/// byte-exact error text, the TS error-class prefix included.
pub fn derive_outcome(doc: &Value) -> Result<Value, DeriveError> {
    let spec = materialize_decl(doc)?;
    let meta = derive_persistence_meta(&spec)?;
    Ok(serialize_meta(&meta))
}

// ════════════════════════════════════════════════════════════════════════════
// RS-H6 batch B — the macro-meta bridge: derivations FROM `EntityMeta`.
// The migration pipeline historically consumed hand-written decl documents
// (the golden fixture wire); the macro-authored entity is the same authoring
// truth in compile-time form. These two derivations close the bridge — the
// brick never writes the decl fragment by hand.
// ════════════════════════════════════════════════════════════════════════════

/// Derive the persistence-shape `foreignKeys` array from the macro meta —
/// the same resolution the reference applies in `getEntityPersistenceMeta`
/// (entity-decorators.ts:1593-1601): `refColumn` defaults to the target key
/// column (uuid by platform construction), `onDelete` restrict, `onUpdate`
/// no_action, `name` `<table>_<column>_fkey`; the referenced schema defaults
/// to the declaring entity's own schema exactly like the pipeline resolves
/// the synthesized target (meta_derivation.rs:2080-2084).
pub fn foreign_keys_meta(entity: &crate::meta::EntityMeta) -> Vec<Value> {
    let mut out = Vec::new();
    for col in entity.columns {
        let Some(fk) = col.foreign_key else { continue };
        out.push(Value::object([
            entry_pair("column", Value::string(col.name)),
            entry_pair("refSchema", Value::string(entity.schema)),
            entry_pair("refTable", Value::string(fk.target)),
            entry_pair("refColumn", Value::string(fk.column.unwrap_or("uuid"))),
            entry_pair(
                "onDelete",
                Value::string(fk.on_delete.unwrap_or("restrict")),
            ),
            entry_pair(
                "onUpdate",
                Value::string(fk.on_update.unwrap_or("no_action")),
            ),
            entry_pair(
                "name",
                Value::string(
                    fk.name
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("{}_{}_fkey", entity.table, col.name)),
                ),
            ),
        ]));
    }
    out
}

/// Derive the decl document for the migration pipeline from the macro meta —
/// the bridge that makes the pipeline consume the compile-time authoring
/// truth instead of a hand-written fragment. Column shape mirrors the golden
/// fixture wire: `pg_type` travels in its canonical spelled form (the macro
/// meta already carries modifiers applied); `foreign_key` uses the object
/// form so every authored option reaches the pipeline verbatim.
pub fn entity_decl_document(entity: &crate::meta::EntityMeta) -> Value {
    let mut columns = Vec::new();
    for col in entity.columns {
        let mut obj = vec![
            entry_pair("property_key", Value::string(col.property)),
            entry_pair("sql_name", Value::string(col.name)),
            entry_pair("pg_type", Value::string(col.pg_type)),
            entry_pair("nullable", Value::Bool(col.nullable)),
        ];
        if col.key {
            obj.push(entry_pair("key", Value::Bool(true)));
            if let Some(kg) = col.key_generated {
                obj.push(entry_pair("key_generated", Value::string(kg)));
            }
        }
        if col.unique {
            obj.push(entry_pair("unique", Value::Bool(true)));
        }
        if let Some(d) = col.default_sql {
            obj.push(entry_pair("default_sql", Value::string(d)));
        }
        if let Some(re) = col.ref_entity {
            obj.push(entry_pair("ref", Value::string(re)));
        }
        if let Some(fk) = col.foreign_key {
            let mut fk_obj = vec![entry_pair("table", Value::string(fk.target))];
            if let Some(c) = fk.column {
                fk_obj.push(entry_pair("column", Value::string(c)));
            }
            if let Some(v) = fk.on_delete {
                fk_obj.push(entry_pair("on_delete", Value::string(v)));
            }
            if let Some(v) = fk.on_update {
                fk_obj.push(entry_pair("on_update", Value::string(v)));
            }
            if let Some(v) = fk.name {
                fk_obj.push(entry_pair("name", Value::string(v)));
            }
            obj.push(entry_pair("foreign_key", Value::object(fk_obj)));
        }
        columns.push(Value::object(obj));
    }
    let mut doc = vec![
        entry_pair("schema", Value::string(entity.schema)),
        entry_pair("table_name", Value::string(entity.table)),
        entry_pair("columns", Value::Array(columns)),
    ];
    if let Some(rel) = entity.relation {
        let mut rel_obj = vec![
            entry_pair("parent_field", Value::string(rel.parent_field)),
            entry_pair("child_field", Value::string(rel.child_field)),
        ];
        if let Some(t) = rel.type_field {
            rel_obj.push(entry_pair("type_field", Value::string(t)));
        }
        if rel.hierarchical {
            rel_obj.push(entry_pair("hierarchical", Value::Bool(true)));
        }
        doc.push(entry_pair("relation", Value::object(rel_obj)));
    }
    Value::object(doc)
}

/// Derive the served `relation` facet wire value from the macro meta — the
/// byte-verbatim mirror of the reference facet the SDK router spreads into
/// the served meta (`relation: cfg.service.relationFacet` entity-router.ts
/// :739). The composition wires `relation_facet` with one call — never a
/// hand-assembled object that can drift from the declaration.
pub fn relation_facet_value(entity: &crate::meta::EntityMeta) -> Option<Value> {
    let rel = entity.relation?;
    let mut obj = vec![
        entry_pair("parent_field", Value::string(rel.parent_field)),
        entry_pair("child_field", Value::string(rel.child_field)),
    ];
    if let Some(t) = rel.type_field {
        obj.push(entry_pair("type_field", Value::string(t)));
    }
    if rel.hierarchical {
        obj.push(entry_pair("hierarchical", Value::Bool(true)));
    }
    Some(Value::object(obj))
}
