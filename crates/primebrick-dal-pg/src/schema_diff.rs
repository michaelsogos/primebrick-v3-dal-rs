//! schema_diff — port of the dal-v3 schema-diff pipeline measured by the
//! schema-ddl-generation surface: materialized entity declarations →
//! canonical entity snapshot → diff against the synthetic empty database →
//! SQL patch bytes. Reference: primebrick-dal-v3/src/schema-diff/
//! build-entity-snapshot.ts, schema-snapshot.ts, emit-sql-patch.ts.
//!
//! Frontier note (honest scoping, ledgered in the wave census-closure): the
//! measured surface is the CREATION plane — the database snapshot is the
//! empty document by construction, so the deep comparison machinery of
//! compareSnapshots (rename heuristics, index-equivalence, type/nullability/
//! default mismatch detection) never executes in the reference either: the
//! per-table loop body is guarded by `if (!dbKeys.has(key)) continue` and no
//! key is ever shared. compare_snapshots below ports the structural skeleton
//! faithfully — table-set diff in insertion order — and carries the per-table
//! diff entries as empty; the heuristic submodule is not ported because no
//! input of this surface can reach it. When a future wave measures the
//! alteration plane, the deep compare lands with its own golden coverage.

use primebrick_core::Value;

use crate::meta_derivation::{
    DeriveError, OrderedMap, TypeHints, derive_persistence_meta, materialize_decl, obj_get,
    resolve_pg_type_for_schema,
};

// ─── snapshot shapes (schema-types.ts mirror — entity-side subset) ─────────

#[derive(Debug, Clone)]
pub struct SnapColumn {
    pub name: String,
    pub ordinal: i64,
    pub data_type: String,
    pub is_primary_key: bool,
    pub is_unique: bool,
    pub is_identity: bool,
    pub nullable: Option<bool>,
    pub default_sql: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SnapIndex {
    pub name: String,
    pub columns: Vec<String>,
    pub using_method: String,
    pub opclass: Option<String>,
    pub where_clause: Option<String>,
    pub is_unique: bool,
    pub nulls_not_distinct: bool,
    pub sort: Vec<Option<String>>,
    pub nulls: Vec<Option<String>>,
    /// Raw SQL expression keys (the @Relation pair-unique derivation) —
    /// emitted verbatim parenthesized BEFORE the plain columns.
    pub expressions: Vec<String>,
    /// Index storage parameters (`pg_class.reloptions`) — compared only
    /// when the entity declares them.
    pub with_storage: Option<Vec<(String, String)>>,
    /// Database side only: full `pg_get_indexdef` rendering — the
    /// normalized-comparison fallback for expression indexes.
    pub definition: Option<String>,
    /// Database side only: the index backs a UNIQUE/PK constraint — drop
    /// must emit ALTER TABLE … DROP CONSTRAINT.
    pub is_constraint: bool,
}

#[derive(Debug, Clone)]
pub struct SnapFk {
    pub name: String,
    pub column: String,
    pub ref_schema: String,
    pub ref_table: String,
    pub ref_column: String,
    pub on_delete: String,
    pub on_update: String,
}

#[derive(Debug, Clone)]
pub struct SnapPartition {
    pub column: String,
    pub interval: String,
    pub keep_table: bool,
    pub premake: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct SnapRetention {
    #[allow(dead_code)]
    pub column: String,
    pub duration: String,
}

#[derive(Debug, Clone)]
pub struct SnapTable {
    pub schema: String,
    pub name: String,
    pub is_auditable: bool,
    pub audit_retention: Option<String>,
    pub partition: Option<SnapPartition>,
    pub retention: Option<SnapRetention>,
    pub indexes: Vec<SnapIndex>,
    pub foreign_keys: Vec<SnapFk>,
    pub columns: OrderedMap<SnapColumn>,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub tables: OrderedMap<SnapTable>,
}

// ─── small wire accessors over the meta Value ──────────────────────────────

fn mstr(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.to_string())
}

fn mbool(v: &Value) -> Option<bool> {
    v.as_bool()
}

fn mnum(v: &Value) -> Option<f64> {
    v.as_number().or_else(|| {
        v.as_bigint()
            .and_then(|b| b.to_string().parse::<f64>().ok())
    })
}

// ─── uniqueGroups mirror (build-entity-snapshot.ts:33) ─────────────────────
// bare isUnique → auto-named single group `<table>_<col>_uq`; memberships
// grouped by name ordered by `order`. aliveOnly = spec.aliveOnly ?? entity
// deletable; a secured column never carries a physical unique index.

fn unique_groups(meta: &Value, table_name: &str) -> Vec<SnapIndex> {
    let columns = match obj_get(meta, "columns").and_then(|c| c.as_object()) {
        Some(c) => c,
        None => return Vec::new(),
    };
    let deletable = columns
        .iter()
        .any(|(_, c)| obj_get(c, "deletableType").and_then(|v| v.as_str()) == Some("DELETED_AT"));
    // class-level uniqueIndexes decls keyed by name, in declaration order
    let mut decls: OrderedMap<Value> = OrderedMap::new();
    if let Some(arr) = obj_get(meta, "uniqueIndexes").and_then(|v| v.as_array()) {
        for spec in arr {
            if let Some(n) = obj_get(spec, "name").and_then(|v| v.as_str()) {
                decls.insert(n.to_string(), spec.clone());
            }
        }
    }
    #[derive(Clone)]
    struct Member {
        col: String,
        order: f64,
    }
    let mut groups: OrderedMap<Vec<Member>> = OrderedMap::new();
    for (sql_name, c) in columns.iter() {
        if obj_get(c, "isUnique").and_then(mbool) != Some(true) {
            continue;
        }
        if obj_get(c, "fieldSecured").and_then(mbool) == Some(true) {
            continue;
        }
        let mut matched = false;
        if let Some(uniques) = obj_get(c, "uniques").and_then(|v| v.as_array()) {
            for u in uniques {
                let Some(uname) = obj_get(u, "name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let order = obj_get(u, "order").and_then(mnum).unwrap_or(0.0);
                if let Some(existing) = groups.get_mut(uname) {
                    existing.push(Member {
                        col: sql_name.to_string(),
                        order,
                    });
                } else {
                    groups.insert(
                        uname.to_string(),
                        vec![Member {
                            col: sql_name.to_string(),
                            order,
                        }],
                    );
                }
                matched = true;
            }
        }
        if !matched {
            let auto = format!("{table_name}_{sql_name}_uq");
            if groups.get(&auto).is_none() {
                groups.insert(
                    auto,
                    vec![Member {
                        col: sql_name.to_string(),
                        order: 0.0,
                    }],
                );
            }
        }
    }
    let mut out = Vec::new();
    for (name, members) in groups.iter() {
        let mut members: Vec<Member> = members.to_vec();
        members.sort_by(|a, b| {
            a.order
                .partial_cmp(&b.order)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let spec = decls.get(name);
        let spec_where = spec.and_then(|s| obj_get(s, "where")).and_then(mstr);
        let spec_alive = spec.and_then(|s| obj_get(s, "aliveOnly")).and_then(mbool);
        let spec_nnd = spec
            .and_then(|s| obj_get(s, "nullsNotDistinct"))
            .and_then(mbool)
            .unwrap_or(false);
        let alive_only = spec_alive.unwrap_or(deletable);
        let where_clause = match (&spec_where, alive_only) {
            (Some(w), true) => Some(format!("({w}) AND (deleted_at IS NULL)")),
            (Some(w), false) => Some(w.clone()),
            (None, true) => Some("deleted_at IS NULL".to_string()),
            (None, false) => None,
        };
        out.push(SnapIndex {
            name: name.clone(),
            columns: members.iter().map(|m| m.col.clone()).collect(),
            using_method: "btree".to_string(),
            opclass: None,
            where_clause,
            is_unique: true,
            nulls_not_distinct: spec_nnd,
            sort: Vec::new(),
            nulls: Vec::new(),
            expressions: Vec::new(),
            with_storage: None,
            definition: None,
            is_constraint: false,
        });
    }
    out
}

// ─── index/foreign-key pass-through from the meta value ────────────────────

fn index_from_meta(v: &Value) -> SnapIndex {
    let cols = obj_get(v, "columns")
        .and_then(|c| c.as_array())
        .map(|a| a.iter().filter_map(mstr).collect())
        .unwrap_or_default();
    let read_flags = |key: &str| -> Vec<Option<String>> {
        obj_get(v, key)
            .and_then(|s| s.as_array())
            .map(|a| a.iter().map(mstr).collect())
            .unwrap_or_default()
    };
    SnapIndex {
        name: obj_get(v, "name").and_then(mstr).unwrap_or_default(),
        columns: cols,
        using_method: obj_get(v, "using")
            .and_then(mstr)
            .unwrap_or_else(|| "btree".to_string()),
        opclass: obj_get(v, "opclass").and_then(mstr),
        where_clause: obj_get(v, "where").and_then(mstr),
        is_unique: obj_get(v, "isUnique").and_then(mbool).unwrap_or(false),
        nulls_not_distinct: obj_get(v, "nullsNotDistinct")
            .and_then(mbool)
            .unwrap_or(false),
        sort: read_flags("sort"),
        nulls: read_flags("nulls"),
        expressions: obj_get(v, "expressions")
            .and_then(|e| e.as_array())
            .map(|a| a.iter().filter_map(mstr).collect())
            .unwrap_or_default(),
        with_storage: obj_get(v, "with").and_then(|w| w.as_object()).map(|o| {
            o.iter()
                .map(|(k, val)| {
                    let s = match val {
                        Value::Str(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::BigInt(b) => b.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => String::new(),
                    };
                    (k.to_string(), s)
                })
                .collect()
        }),
        definition: obj_get(v, "definition").and_then(mstr),
        is_constraint: obj_get(v, "isConstraint").and_then(mbool).unwrap_or(false),
    }
}

fn fk_from_meta(v: &Value) -> SnapFk {
    let g = |k: &str| obj_get(v, k).and_then(mstr).unwrap_or_default();
    SnapFk {
        name: g("name"),
        column: g("column"),
        ref_schema: g("refSchema"),
        ref_table: g("refTable"),
        ref_column: g("refColumn"),
        on_delete: g("onDelete"),
        on_update: g("onUpdate"),
    }
}

// ─── buildEntitySnapshot mirror (build-entity-snapshot.ts:166) ─────────────
// Consumes the derived persistence meta Values (the same object the TS
// pipeline reads off the materialized classes). The fixture path always
// carries the annotations map — empty but present — so the type hint is the
// schema cascade with modifiers applied; unmappable columns throw.

pub fn build_entity_snapshot(metas: &[Value]) -> Result<Snapshot, DeriveError> {
    let mut tables: OrderedMap<SnapTable> = OrderedMap::new();
    let mut crypto_keys_schemas: Vec<String> = Vec::new();

    for meta in metas {
        let table_schema = obj_get(meta, "tableSchema")
            .and_then(mstr)
            .unwrap_or_else(|| "public".to_string());
        let table_name = obj_get(meta, "tableName")
            .and_then(mstr)
            .unwrap_or_default();
        let key = format!("{table_schema}.{table_name}");

        let mut columns: OrderedMap<SnapColumn> = OrderedMap::new();
        let mut ord: i64 = 1;
        let meta_cols = obj_get(meta, "columns").and_then(|c| c.as_object());
        let mut secured: Vec<String> = Vec::new();
        if let Some(mc) = meta_cols {
            for (sql_name, c) in mc.iter() {
                if obj_get(c, "fieldSecured").and_then(mbool) == Some(true) {
                    secured.push(sql_name.to_string());
                    continue;
                }
                let hints = TypeHints {
                    property_key: obj_get(c, "propertyKey")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default(),
                    explicit_pg_type: obj_get(c, "pgType").and_then(|v| v.as_str()),
                    length: obj_get(c, "length").and_then(mnum),
                    precision: obj_get(c, "precision").and_then(mnum),
                    scale: obj_get(c, "scale").and_then(mnum),
                    auditable_type: obj_get(c, "auditableType").and_then(|v| v.as_str()),
                    deletable_type: obj_get(c, "deletableType").and_then(|v| v.as_str()),
                    synchronizable_type: obj_get(c, "synchronizableType").and_then(|v| v.as_str()),
                    is_key: obj_get(c, "isKey").and_then(mbool).unwrap_or(false),
                    key_generated: None,
                    js_type: obj_get(c, "jsType").and_then(|v| v.as_str()),
                };
                let hint = resolve_pg_type_for_schema(&hints)?;
                columns.insert(
                    sql_name.to_string(),
                    SnapColumn {
                        name: sql_name.to_string(),
                        ordinal: ord,
                        data_type: hint,
                        is_primary_key: obj_get(c, "isKey").and_then(mbool).unwrap_or(false),
                        is_unique: obj_get(c, "isUnique").and_then(mbool).unwrap_or(false),
                        is_identity: obj_get(c, "usePostgresIdentity")
                            .and_then(mbool)
                            .unwrap_or(false),
                        nullable: obj_get(c, "nullable").and_then(mbool),
                        default_sql: obj_get(c, "defaultSql").and_then(mstr),
                    },
                );
                ord += 1;
            }
        }

        // indexes: declared array first, then the unique groups — reference order.
        let mut indexes: Vec<SnapIndex> = Vec::new();
        if let Some(arr) = obj_get(meta, "indexes").and_then(|v| v.as_array()) {
            for ix in arr {
                indexes.push(index_from_meta(ix));
            }
        }
        indexes.extend(unique_groups(meta, &table_name));

        let foreign_keys: Vec<SnapFk> = obj_get(meta, "foreignKeys")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().map(fk_from_meta).collect())
            .unwrap_or_default();

        let partition = obj_get(meta, "partition").map(|p| SnapPartition {
            column: obj_get(p, "column").and_then(mstr).unwrap_or_default(),
            interval: obj_get(p, "interval").and_then(mstr).unwrap_or_default(),
            keep_table: obj_get(p, "keepTable").and_then(mbool).unwrap_or(false),
            premake: obj_get(p, "premake").and_then(mnum),
        });
        let retention = obj_get(meta, "retention").map(|r| SnapRetention {
            column: obj_get(r, "column").and_then(mstr).unwrap_or_default(),
            duration: obj_get(r, "duration").and_then(mstr).unwrap_or_default(),
        });

        tables.insert(
            key,
            SnapTable {
                schema: table_schema.clone(),
                name: table_name.clone(),
                is_auditable: obj_get(meta, "isAuditable")
                    .and_then(mbool)
                    .unwrap_or(false),
                audit_retention: obj_get(meta, "auditRetention").and_then(mstr),
                partition,
                retention,
                indexes,
                foreign_keys,
                columns,
            },
        );

        // FLE artifacts — `<table>_pii` extension + the per-schema crypto_keys
        // custody table, fixed shapes ratified in the reference.
        if !secured.is_empty() {
            let mut ext: OrderedMap<SnapColumn> = OrderedMap::new();
            ext.insert(
                "entity_uuid".to_string(),
                SnapColumn {
                    name: "entity_uuid".to_string(),
                    ordinal: 1,
                    data_type: "uuid".to_string(),
                    is_primary_key: true,
                    is_unique: false,
                    is_identity: false,
                    nullable: Some(false),
                    default_sql: None,
                },
            );
            for (ext_ord, sql_name) in (2..).zip(secured.iter()) {
                ext.insert(
                    sql_name.clone(),
                    SnapColumn {
                        name: sql_name.clone(),
                        ordinal: ext_ord,
                        data_type: "text".to_string(),
                        is_primary_key: false,
                        is_unique: false,
                        is_identity: false,
                        nullable: Some(true),
                        default_sql: None,
                    },
                );
            }
            tables.insert(
                format!("{table_schema}.{table_name}_pii"),
                SnapTable {
                    schema: table_schema.clone(),
                    name: format!("{table_name}_pii"),
                    is_auditable: false,
                    audit_retention: None,
                    partition: None,
                    retention: None,
                    indexes: Vec::new(),
                    foreign_keys: Vec::new(),
                    columns: ext,
                },
            );
            if !crypto_keys_schemas.contains(&table_schema) {
                crypto_keys_schemas.push(table_schema.clone());
            }
        }
    }

    for schema in crypto_keys_schemas {
        let mut cols: OrderedMap<SnapColumn> = OrderedMap::new();
        let fixed: [(&str, &str, bool, bool, Option<&str>); 4] = [
            ("subject_id", "text", true, false, None),
            ("wrapped_dek", "text", false, true, None),
            (
                "created_at",
                "timestamptz",
                false,
                false,
                Some("clock_timestamp()"),
            ),
            ("destroyed_at", "timestamptz", false, true, None),
        ];
        for (i, (n, t, pk, nullable, def)) in fixed.iter().enumerate() {
            cols.insert(
                n.to_string(),
                SnapColumn {
                    name: n.to_string(),
                    ordinal: (i + 1) as i64,
                    data_type: t.to_string(),
                    is_primary_key: *pk,
                    is_unique: false,
                    is_identity: false,
                    nullable: Some(*nullable),
                    default_sql: def.map(|d| d.to_string()),
                },
            );
        }
        tables.insert(
            format!("{schema}.crypto_keys"),
            SnapTable {
                schema: schema.clone(),
                name: "crypto_keys".to_string(),
                is_auditable: false,
                audit_retention: None,
                partition: None,
                retention: None,
                indexes: Vec::new(),
                foreign_keys: Vec::new(),
                columns: cols,
            },
        );
    }

    Ok(Snapshot { tables })
}

// ─── schema-type-normalize.ts port (RS-W63 — evolution plane) ─────────────
// comparablePgType/typesCompatibleForRename/normalizeDefaultExpr — byte
// semantics of the reference, operating on a uniform column-meta view: the
// entity side carries dataType==typname==hint by construction, the database
// side carries the full introspection facts.

#[derive(Debug, Clone, Default)]
pub struct CmpColumn {
    pub ordinal: Option<i64>,
    pub data_type: Option<String>,
    pub typname: Option<String>,
    pub typcategory: Option<String>,
    pub format_type: Option<String>,
    pub is_nullable: Option<bool>,
    pub is_primary_key: bool,
    pub default_sql: Option<String>,
}

fn lower(v: &Option<String>) -> String {
    v.as_deref().unwrap_or("").to_lowercase()
}

fn spatial_bucket(typname: &str, typcategory: &str) -> Option<String> {
    let n = typname.to_lowercase();
    if typcategory == "G" || n == "geometry" || n == "geography" || n == "box2d" || n == "box3d" {
        return Some(format!(
            "spatial:{}",
            if n.is_empty() { "geometry" } else { &n }
        ));
    }
    None
}

pub fn comparable_pg_type(c: &CmpColumn) -> String {
    let typname = lower(&c.typname);
    let typcat = c.typcategory.clone().unwrap_or_default();
    let dt = lower(&c.data_type);
    let fmt = lower(&c.format_type);

    if let Some(sp) = spatial_bucket(&typname, &typcat) {
        return sp;
    }

    if typname.ends_with("[]") || fmt.ends_with("[]") || (dt == "array" && typname.starts_with('_'))
    {
        let base = if fmt.ends_with("[]") {
            fmt[..fmt.len() - 2].to_string()
        } else if typname.ends_with("[]") {
            typname[..typname.len() - 2].to_string()
        } else {
            typname.trim_start_matches('_').to_string()
        };
        return format!(
            "array:{}",
            comparable_pg_type(&CmpColumn {
                typname: Some(base),
                ..Default::default()
            })
        );
    }

    match typname.as_str() {
        "int4" | "integer" => return "int4".to_string(),
        "int8" | "bigint" => return "int8".to_string(),
        "int2" | "smallint" => return "int2".to_string(),
        "bool" | "boolean" => return "bool".to_string(),
        "float4" | "real" => return "float4".to_string(),
        "float8" | "double precision" => return "float8".to_string(),
        "numeric" => return "numeric".to_string(),
        "bpchar" | "char" | "character" => return "char".to_string(),
        "text" => return "text".to_string(),
        "uuid" => return "uuid".to_string(),
        "json" | "jsonb" => return typname.clone(),
        "date" => return "date".to_string(),
        "time" | "timetz" => return typname.clone(),
        _ => {}
    }
    if typname == "varchar" || typname == "character varying" || typname.starts_with("varchar(") {
        return "varchar".to_string();
    }

    const TS_ALIASES: [&str; 4] = [
        "timestamp",
        "timestamptz",
        "timestamp without time zone",
        "timestamp with time zone",
    ];
    if TS_ALIASES.contains(&typname.as_str()) || TS_ALIASES.contains(&dt.as_str()) {
        if typname.contains("tz") || dt.contains("time zone") || fmt.contains("tz") {
            return "timestamptz".to_string();
        }
        return "timestamp".to_string();
    }

    // pgvector — typmod carries the dimension; compare it, don't drop it.
    if typname == "vector"
        || typname.starts_with("vector(")
        || fmt == "vector"
        || fmt.starts_with("vector(")
    {
        let re = regex::Regex::new(r"vector\((\d+)\)").expect("static regex");
        let dim = re
            .captures(&typname)
            .or_else(|| re.captures(&fmt))
            .and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
        return match dim {
            Some(d) => format!("vector({d})"),
            None => "vector".to_string(),
        };
    }

    if !typname.is_empty() {
        return format!("raw:{typname}");
    }
    if !dt.is_empty() {
        return format!("ischema:{dt}");
    }
    if !fmt.is_empty() {
        return format!("format:{fmt}");
    }
    "unknown".to_string()
}

pub fn types_compatible_for_rename(a: &CmpColumn, b: &CmpColumn) -> bool {
    let ca = comparable_pg_type(a);
    let cb = comparable_pg_type(b);
    if ca != "unknown" && cb != "unknown" && ca == cb {
        return true;
    }
    // cross-hint: a loose dataType on one side may equal the other's typname
    if a.data_type.is_some() && b.typname.is_some() {
        let a2 = CmpColumn {
            typname: a.data_type.clone(),
            ..a.clone()
        };
        if comparable_pg_type(&a2) == comparable_pg_type(b) {
            return true;
        }
    }
    if b.data_type.is_some() && a.typname.is_some() {
        let b2 = CmpColumn {
            typname: b.data_type.clone(),
            ..b.clone()
        };
        if comparable_pg_type(a) == comparable_pg_type(&b2) {
            return true;
        }
    }
    false
}

/// normalizeDefaultExpr port — strip `::<type>` casts and redundant outer
/// parens strictly outside single-quoted literals, collapse whitespace.
/// None = no default (or unknown).
pub fn normalize_default_expr(expr: Option<&str>) -> Option<String> {
    let src = expr?.trim().to_string();
    let cast_re = regex::Regex::new(
        r#"^::\s*"?(?:pg_catalog\.)?\w+"?(?:\s+varying|\s+precision|\s+with\s+time\s+zone|\s+without\s+time\s+zone)*(?:\s*\(\s*\d+(?:\s*,\s*\d+)*\s*\))?(?:\s*\[\s\])*"#,
    )
    .expect("static regex");
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut in_q = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_q {
            out.push(ch);
            if ch == '\'' && i + 1 < chars.len() && chars[i + 1] == '\'' {
                out.push('\'');
                i += 1;
            } else if ch == '\'' {
                in_q = false;
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_q = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == ':' && i + 1 < chars.len() && chars[i + 1] == ':' {
            let rest: String = chars[i..].iter().collect();
            if let Some(m) = cast_re.find(&rest) {
                i += m.end();
                continue;
            }
        }
        if ch.is_whitespace() {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    let mut s = out.trim().to_string();
    // pass 2 — strip balanced redundant outer parens (outside quotes)
    loop {
        if !(s.starts_with('(') && s.ends_with(')')) {
            break;
        }
        let inner = &s[1..s.len() - 1];
        let mut depth = 0i32;
        let mut q = false;
        let mut balanced = true;
        for c in inner.chars() {
            if c == '\'' {
                q = !q;
            }
            if q {
                continue;
            }
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth < 0 {
                    balanced = false;
                    break;
                }
            }
        }
        if !balanced || depth != 0 {
            break;
        }
        s = inner.trim().to_string();
    }
    if s.is_empty() { None } else { Some(s) }
}

// ─── schema-rename-heuristics.ts port ──────────────────────────────────────

pub const RENAME_MATCH_RULE_LABELS: [&str; 6] = [
    "compatible_type_same_ordinal",
    "compatible_type_adjacent_ordinal",
    "compatible_type_ordinal_delta_2",
    "weak_untyped_entity_same_ordinal_same_nullability",
    "weak_untyped_entity_adjacent_ordinal_same_nullability",
    "compatible_type_ordinal_metadata_unavailable",
];

pub const RENAME_HEURISTIC_AGENT_INSTRUCTION: &str = "renameHeuristicUserReviewRequired is true: ambiguous rename candidates were detected. You MUST ask the user which renames (if any) to apply before running suggested ALTER ... RENAME COLUMN or generating migrations from likelyRenames.";

fn weak_untyped_entity(e: &CmpColumn) -> bool {
    e.typname.as_deref().unwrap_or("").is_empty() && e.data_type.as_deref().unwrap_or("").is_empty()
}

fn same_nullability(e: &CmpColumn, d: &CmpColumn) -> bool {
    e.is_nullable.is_some() && d.is_nullable.is_some() && e.is_nullable == d.is_nullable
}

fn ordinal_delta(e: &CmpColumn, d: &CmpColumn) -> Option<i64> {
    match (e.ordinal, d.ordinal) {
        (Some(a), Some(b)) => Some((a - b).abs()),
        _ => None,
    }
}

/// classifyRenamePair port — the single strictest tier that applies, or None.
fn classify_rename_pair(e: &CmpColumn, d: &CmpColumn) -> Option<(usize, Vec<String>)> {
    let delta = ordinal_delta(e, d);
    let typ = types_compatible_for_rename(e, d);

    if typ && delta == Some(0) {
        return Some((
            0,
            vec![
                format!("compatible_type:{}", comparable_pg_type(e)),
                "same_ordinal_position".to_string(),
            ],
        ));
    }
    if typ && delta == Some(1) {
        return Some((
            1,
            vec![
                format!("compatible_type:{}", comparable_pg_type(e)),
                "adjacent_ordinal_position".to_string(),
            ],
        ));
    }
    if typ && delta == Some(2) {
        return Some((
            2,
            vec![
                format!("compatible_type:{}", comparable_pg_type(e)),
                "ordinal_delta_2".to_string(),
            ],
        ));
    }
    if !typ && weak_untyped_entity(e) && same_nullability(e, d) && delta == Some(0) {
        return Some((
            3,
            vec![
                "weak_no_entity_type_hint".to_string(),
                "same_ordinal_position".to_string(),
                "same_nullability".to_string(),
            ],
        ));
    }
    if !typ && weak_untyped_entity(e) && same_nullability(e, d) && delta == Some(1) {
        return Some((
            4,
            vec![
                "weak_no_entity_type_hint".to_string(),
                "adjacent_ordinal_position".to_string(),
                "same_nullability".to_string(),
            ],
        ));
    }
    if typ && delta.is_none() {
        return Some((
            5,
            vec![
                format!("compatible_type:{}", comparable_pg_type(e)),
                "ordinal_metadata_unavailable".to_string(),
            ],
        ));
    }
    None
}

#[derive(Debug, Clone)]
pub struct RenamePair {
    pub entity_column: String,
    pub database_column: String,
    pub tier: usize,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RenameTierAmbiguity {
    pub tier: usize,
    pub competing_entity: Vec<String>,
    pub competing_database: Vec<String>,
    pub pairs: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct RenameOutcome {
    pub renames: Vec<RenamePair>,
    pub ambiguities: Vec<RenameTierAmbiguity>,
    pub user_review_required: bool,
}

/// findLikelyRenames port — ordinal-indexed candidate generation, tier
/// buckets, ambiguity detection over raw tier content, greedy 1:1 with
/// PK-pair-then-lexicographic stable order.
pub fn find_likely_renames(
    schema: &str,
    table: &str,
    entity_only: &[String],
    database_only: &[String],
    entity_columns: &OrderedMap<CmpColumn>,
    database_columns: &OrderedMap<CmpColumn>,
) -> RenameOutcome {
    let db_only_set: std::collections::HashSet<&String> = database_only.iter().collect();
    // DB-only names grouped by ordinal, insertion order per ordinal
    let mut db_ord_index: std::collections::HashMap<i64, Vec<String>> =
        std::collections::HashMap::new();
    for name in database_only {
        if let Some(o) = database_columns.get(name).and_then(|c| c.ordinal) {
            db_ord_index.entry(o).or_default().push(name.clone());
        }
    }
    let max_tier = RENAME_MATCH_RULE_LABELS.len() - 1;
    let mut buckets: Vec<Vec<RenamePair>> = (0..=max_tier).map(|_| Vec::new()).collect();
    let mut pair_seen: Vec<std::collections::HashSet<String>> = (0..=max_tier)
        .map(|_| std::collections::HashSet::new())
        .collect();

    for e in entity_only {
        let em = match entity_columns.get(e) {
            Some(c) => c,
            None => continue,
        };
        // candidateDatabaseColumnsForEntity — ordinal window plus
        // ordinal-less db columns (tier-5 pairs)
        let mut candidates: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        match em.ordinal {
            None => {
                for d in database_only {
                    if db_only_set.contains(d) && !seen.contains(d) {
                        seen.insert(d.clone());
                        candidates.push(d.clone());
                    }
                }
            }
            Some(eo) => {
                for ord in [eo, eo - 1, eo + 1, eo - 2, eo + 2] {
                    if let Some(names) = db_ord_index.get(&ord) {
                        for n in names {
                            if db_only_set.contains(n) && !seen.contains(n) {
                                seen.insert(n.clone());
                                candidates.push(n.clone());
                            }
                        }
                    }
                }
                for d in database_only {
                    if db_only_set.contains(d)
                        && database_columns.get(d).and_then(|c| c.ordinal).is_none()
                        && !seen.contains(d)
                    {
                        seen.insert(d.clone());
                        candidates.push(d.clone());
                    }
                }
            }
        }
        for d in candidates {
            let dm = match database_columns.get(&d) {
                Some(c) => c,
                None => continue,
            };
            if let Some((tier, reasons)) = classify_rename_pair(em, dm) {
                let key = format!("{e}\0{d}");
                if pair_seen[tier].contains(&key) {
                    continue;
                }
                pair_seen[tier].insert(key);
                buckets[tier].push(RenamePair {
                    entity_column: e.clone(),
                    database_column: d.clone(),
                    tier,
                    reasons,
                });
            }
        }
    }

    // ambiguity detection over the raw tier content, before greedy
    let mut ambiguities: Vec<RenameTierAmbiguity> = Vec::new();
    for (tier, bucket) in buckets.iter().enumerate() {
        if bucket.is_empty() {
            continue;
        }
        let mut e_deg: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        let mut d_deg: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for p in bucket {
            *e_deg.entry(p.entity_column.as_str()).or_insert(0) += 1;
            *d_deg.entry(p.database_column.as_str()).or_insert(0) += 1;
        }
        let mut competing_e: Vec<String> = e_deg
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(name, _)| name.to_string())
            .collect();
        let mut competing_d: Vec<String> = d_deg
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(name, _)| name.to_string())
            .collect();
        competing_e.sort();
        competing_d.sort();
        if competing_e.is_empty() && competing_d.is_empty() {
            continue;
        }
        // reference fidelity: pairs sort by entity column then database
        // column (localeCompare — byte order for the ASCII names this
        // surface contracts) — the documented deterministic order.
        let mut pairs: Vec<(String, String)> = bucket
            .iter()
            .map(|p| (p.entity_column.clone(), p.database_column.clone()))
            .collect();
        pairs.sort();
        ambiguities.push(RenameTierAmbiguity {
            tier,
            competing_entity: competing_e,
            competing_database: competing_d,
            pairs,
        });
    }
    let user_review_required = !ambiguities.is_empty();

    // greedy 1:1 — tiers in order, PK-pair preferred then lexicographic
    let mut used_e: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut used_d: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out: Vec<RenamePair> = Vec::new();
    for bucket in &buckets {
        let mut list = bucket.clone();
        list.sort_by(|a, b| {
            let a_pk = entity_columns
                .get(&a.entity_column)
                .zip(database_columns.get(&a.database_column))
                .is_some_and(|(ec, dc)| ec.is_primary_key && dc.is_primary_key);
            let b_pk = entity_columns
                .get(&b.entity_column)
                .zip(database_columns.get(&b.database_column))
                .is_some_and(|(ec, dc)| ec.is_primary_key && dc.is_primary_key);
            (if a_pk { 0 } else { 1 })
                .cmp(&(if b_pk { 0 } else { 1 }))
                .then_with(|| a.entity_column.cmp(&b.entity_column))
                .then_with(|| a.database_column.cmp(&b.database_column))
        });
        for p in list {
            if used_e.contains(&p.entity_column) || used_d.contains(&p.database_column) {
                continue;
            }
            used_e.insert(p.entity_column.clone());
            used_d.insert(p.database_column.clone());
            out.push(p);
        }
    }
    out.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.entity_column.cmp(&b.entity_column))
            .then_with(|| a.database_column.cmp(&b.database_column))
    });

    // suggestedSql is derived at wire-construction time — schema/table ride
    // the compare call, exactly like the reference closure.
    let _ = (schema, table);
    RenameOutcome {
        renames: out,
        ambiguities,
        user_review_required,
    }
}

// ─── database snapshot document parsing (schema-types.ts db-side) ─────────
// The wire document mirrors build-database-snapshot output: per-column
// typname/formatType/ordinalPosition facts, index definition/isConstraint,
// capturesDefaults on the envelope. Integers arrive as BigInt through the
// ext-json transport — ordinal reads accept both numeric forms.

fn wire_i64(v: &Value) -> Option<i64> {
    v.as_bigint()
        .and_then(|b| b.to_string().parse::<i64>().ok())
        .or_else(|| v.as_number().map(|n| n as i64))
}

fn cmp_column_from_wire(v: &Value) -> CmpColumn {
    CmpColumn {
        ordinal: obj_get(v, "ordinalPosition").and_then(wire_i64),
        data_type: obj_get(v, "dataType").and_then(mstr),
        typname: obj_get(v, "typname").and_then(mstr),
        typcategory: obj_get(v, "typcategory").and_then(mstr),
        format_type: obj_get(v, "formatType").and_then(mstr),
        is_nullable: obj_get(v, "isNullable").and_then(mbool),
        is_primary_key: obj_get(v, "isPrimaryKey").and_then(mbool).unwrap_or(false),
        default_sql: obj_get(v, "defaultSql").and_then(mstr),
    }
}

fn cmp_column_from_entity(c: &SnapColumn) -> CmpColumn {
    // entity side: dataType == typname == resolved hint (build-entity-
    // snapshot.ts:163-164), no formatType/typcategory — the catalog facts
    // simply do not exist on the intent side.
    CmpColumn {
        ordinal: Some(c.ordinal),
        data_type: Some(c.data_type.clone()),
        typname: Some(c.data_type.clone()),
        typcategory: None,
        format_type: None,
        is_nullable: c.nullable,
        is_primary_key: c.is_primary_key,
        default_sql: c.default_sql.clone(),
    }
}

struct DbTable {
    columns: OrderedMap<CmpColumn>,
    indexes: Vec<SnapIndex>,
    foreign_keys: Vec<SnapFk>,
}

fn parse_db_table(v: &Value) -> DbTable {
    let mut columns: OrderedMap<CmpColumn> = OrderedMap::new();
    if let Some(cols) = obj_get(v, "columns").and_then(|c| c.as_object()) {
        for (name, cv) in cols.iter() {
            columns.insert(name.to_string(), cmp_column_from_wire(cv));
        }
    }
    let indexes = obj_get(v, "indexes")
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().map(index_from_meta).collect())
        .unwrap_or_default();
    let foreign_keys = obj_get(v, "foreignKeys")
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().map(fk_from_meta).collect())
        .unwrap_or_default();
    DbTable {
        columns,
        indexes,
        foreign_keys,
    }
}

// ─── compareSnapshots port (schema-snapshot.ts:99) — the general plane ────
// entity snapshot struct vs database wire document → the diff as the
// canonical WIRE value (the reference passes the plain JS object everywhere;
// one representation, never a typed shadow that could drift). Field order
// is the reference object-literal order — byte contract.

fn str_arr(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::string(s.clone())).collect())
}

fn norm_where(w: &Option<String>) -> String {
    w.as_deref()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '(' && *c != ')')
        .collect::<String>()
        .to_lowercase()
}

fn norm_keys(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '(' && *c != ')' && *c != '"')
        .collect::<String>()
        .to_lowercase()
}

fn entity_key_sig(ix: &SnapIndex) -> Option<String> {
    if ix.expressions.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = ix.expressions.clone();
    parts.extend(ix.columns.iter().cloned());
    Some(norm_keys(&parts.join(",")))
}

fn db_key_sig(ix: &SnapIndex) -> String {
    if !ix.expressions.is_empty() {
        let mut parts: Vec<String> = ix.expressions.clone();
        parts.extend(ix.columns.iter().cloned());
        return norm_keys(&parts.join(","));
    }
    let def = ix.definition.clone().unwrap_or_default();
    // open = first "(" after the using clause — paren-balanced extraction
    let lower = def.to_lowercase();
    let using_pos = lower.find("using ");
    let search_from = match using_pos {
        Some(p) => {
            // skip past the method word
            let after = &def[p + 6..];
            let method_end = after
                .find(|c: char| c.is_whitespace() || c == '(')
                .unwrap_or(0);
            p + 6 + method_end
        }
        None => 0,
    };
    let bytes = def.as_bytes();
    let mut open: i64 = -1;
    for (i, &b) in bytes.iter().enumerate().skip(search_from) {
        if b == b'(' {
            open = i as i64;
            break;
        }
    }
    if open < 0 {
        return String::new();
    }
    let mut depth = 0i32;
    let chars: Vec<char> = def.chars().collect();
    // operate on chars for unicode safety — find the matching close
    let mut started = false;
    let mut inner = String::new();
    for (i, c) in chars.iter().enumerate().skip(open as usize) {
        if *c == '(' {
            depth += 1;
            if started {
                inner.push(*c);
            }
            started = true;
            continue;
        }
        if *c == ')' {
            depth -= 1;
            if depth == 0 {
                return norm_keys(&inner);
            }
            inner.push(*c);
            continue;
        }
        if started {
            inner.push(*c);
        }
        let _ = i;
    }
    String::new()
}

fn same_index_keys(ei: &SnapIndex, di: &SnapIndex) -> bool {
    if let Some(sig) = entity_key_sig(ei) {
        return sig == db_key_sig(di);
    }
    ei.columns.len() == di.columns.len()
        && ei
            .columns
            .iter()
            .zip(di.columns.iter())
            .all(|(a, b)| a == b)
}

fn key_flags(ix: &SnapIndex) -> String {
    ix.columns
        .iter()
        .enumerate()
        .map(|(i, _)| {
            let desc = ix.sort.get(i).and_then(|s| s.clone()).as_deref() == Some("desc");
            let nulls_first = match ix.nulls.get(i).and_then(|n| n.clone()) {
                Some(n) => n == "first",
                None => desc,
            };
            format!(
                "{}{}",
                if desc { "d" } else { "a" },
                if nulls_first { "f" } else { "l" }
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn same_key_order(ei: &SnapIndex, di: &SnapIndex) -> bool {
    if entity_key_sig(ei).is_some() {
        return true;
    }
    key_flags(ei) == key_flags(di)
}

fn same_with(ei: &SnapIndex, di: &SnapIndex) -> bool {
    let Some(ew) = &ei.with_storage else {
        return true;
    };
    let dw: Vec<(String, String)> = di.with_storage.clone().unwrap_or_default();
    ew.iter().all(|(k, v)| {
        dw.iter()
            .find(|(dk, _)| dk == k)
            .is_some_and(|(_, dv)| dv == v)
    })
}

fn equiv_index(ei: &SnapIndex, di: &SnapIndex) -> bool {
    ei.is_unique == di.is_unique
        && ei.using_method == di.using_method
        && same_index_keys(ei, di)
        && same_key_order(ei, di)
        && norm_where(&ei.where_clause) == norm_where(&di.where_clause)
        && same_with(ei, di)
}

pub fn compare_snapshots(entity_snap: &Snapshot, db_wire: &Value) -> Value {
    let captures_defaults = obj_get(db_wire, "capturesDefaults").and_then(mbool) == Some(true);

    // database tables in wire insertion order
    let mut db_tables: OrderedMap<DbTable> = OrderedMap::new();
    if let Some(tabs) = obj_get(db_wire, "tables").and_then(|t| t.as_object()) {
        for (key, tv) in tabs.iter() {
            db_tables.insert(key.to_string(), parse_db_table(tv));
        }
    }

    let entity_keys: Vec<String> = entity_snap.tables.keys().cloned().collect();
    let db_keys: Vec<String> = db_tables.keys().cloned().collect();
    let only_in_entity_tables: Vec<String> = entity_keys
        .iter()
        .filter(|k| !db_tables.contains(k))
        .cloned()
        .collect();
    let only_in_database_tables: Vec<String> = db_keys
        .iter()
        .filter(|k| !entity_snap.tables.contains(k))
        .cloned()
        .collect();

    let mut any_rename_review = false;
    let mut table_entries: Vec<(String, Value)> = Vec::new();

    for key in &entity_keys {
        if !db_tables.contains(key) {
            continue;
        }
        let et = entity_snap.tables.get(key).expect("key from iteration");
        let dt = db_tables.get(key).expect("shared key");

        // uniform column views
        let mut e_cols: OrderedMap<CmpColumn> = OrderedMap::new();
        for (name, c) in et.columns.iter() {
            e_cols.insert(name.clone(), cmp_column_from_entity(c));
        }
        let d_cols = &dt.columns;

        let raw_only_e: Vec<String> = e_cols
            .keys()
            .filter(|c| !d_cols.contains(c))
            .cloned()
            .collect();
        let raw_only_d: Vec<String> = d_cols
            .keys()
            .filter(|c| !e_cols.contains(c))
            .cloned()
            .collect();

        let rename = find_likely_renames(
            &et.schema,
            &et.name,
            &raw_only_e,
            &raw_only_d,
            &e_cols,
            d_cols,
        );
        if rename.user_review_required {
            any_rename_review = true;
        }

        let renamed_e: std::collections::HashSet<&str> = if !rename.user_review_required {
            rename
                .renames
                .iter()
                .map(|r| r.entity_column.as_str())
                .collect()
        } else {
            std::collections::HashSet::new()
        };
        let renamed_d: std::collections::HashSet<&str> = if !rename.user_review_required {
            rename
                .renames
                .iter()
                .map(|r| r.database_column.as_str())
                .collect()
        } else {
            std::collections::HashSet::new()
        };
        let only_in_entity_columns: Vec<String> = raw_only_e
            .iter()
            .filter(|c| !renamed_e.contains(c.as_str()))
            .cloned()
            .collect();
        let only_in_database_columns: Vec<String> = raw_only_d
            .iter()
            .filter(|c| !renamed_d.contains(c.as_str()))
            .cloned()
            .collect();

        // ── column mismatch scans (entity insertion order, shared only) ──
        let mut type_mismatches: Vec<Value> = Vec::new();
        let mut nullability_mismatches: Vec<Value> = Vec::new();
        let mut default_mismatches: Vec<Value> = Vec::new();
        for col in e_cols.keys().filter(|c| d_cols.contains(c)) {
            let ec = e_cols.get(col).expect("iterated");
            let dc = d_cols.get(col).expect("shared");
            let e_comp = comparable_pg_type(ec);
            let d_comp = comparable_pg_type(dc);
            if e_comp != "unknown" && e_comp != d_comp {
                type_mismatches.push(Value::object([
                    ("column".to_string(), Value::string(col.clone())),
                    ("entityComparable".to_string(), Value::string(e_comp)),
                    ("databaseComparable".to_string(), Value::string(d_comp)),
                    (
                        "entityType".to_string(),
                        ec.data_type
                            .clone()
                            .map(Value::string)
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "databaseType".to_string(),
                        dc.data_type
                            .clone()
                            .or(dc.format_type.clone())
                            .map(Value::string)
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "entityTypname".to_string(),
                        ec.typname.clone().map(Value::string).unwrap_or(Value::Null),
                    ),
                    (
                        "databaseTypname".to_string(),
                        dc.typname.clone().map(Value::string).unwrap_or(Value::Null),
                    ),
                ]));
            }
            if ec.is_nullable.is_some()
                && dc.is_nullable.is_some()
                && ec.is_nullable != dc.is_nullable
            {
                nullability_mismatches.push(Value::object([
                    ("column".to_string(), Value::string(col.clone())),
                    (
                        "entityNullable".to_string(),
                        ec.is_nullable.map(Value::Bool).unwrap_or(Value::Null),
                    ),
                    (
                        "databaseNullable".to_string(),
                        dc.is_nullable.map(Value::Bool).unwrap_or(Value::Null),
                    ),
                ]));
            }
            if captures_defaults {
                let e_def = normalize_default_expr(ec.default_sql.as_deref());
                let d_def = normalize_default_expr(dc.default_sql.as_deref());
                if d_def
                    .as_deref()
                    .is_some_and(|dd| dd.starts_with("nextval("))
                {
                    continue;
                }
                if e_def != d_def {
                    default_mismatches.push(Value::object([
                        ("column".to_string(), Value::string(col.clone())),
                        (
                            "entityDefault".to_string(),
                            e_def.map(Value::string).unwrap_or(Value::Null),
                        ),
                        (
                            "databaseDefault".to_string(),
                            d_def.map(Value::string).unwrap_or(Value::Null),
                        ),
                    ]));
                }
            }
        }

        // ── index diff (matched by name, equivalence on the entity side) ──
        let d_idx_list = &dt.indexes;
        let d_idx_names: std::collections::HashSet<&str> =
            d_idx_list.iter().map(|i| i.name.as_str()).collect();
        let e_idx_names: std::collections::HashSet<&str> =
            et.indexes.iter().map(|i| i.name.as_str()).collect();
        let only_in_entity_indexes: Vec<String> = et
            .indexes
            .iter()
            .filter(|ei| {
                !d_idx_names.contains(ei.name.as_str())
                    && !d_idx_list.iter().any(|di| equiv_index(ei, di))
            })
            .map(|ei| ei.name.clone())
            .collect();
        let only_in_database_indexes: Vec<String> = dt
            .indexes
            .iter()
            .filter(|di| !e_idx_names.contains(di.name.as_str()))
            .map(|di| di.name.clone())
            .collect();
        let mut index_mismatches: Vec<Value> = Vec::new();
        for ei in &et.indexes {
            let Some(di) = dt.indexes.iter().find(|cand| cand.name == ei.name) else {
                continue;
            };
            if ei.using_method != di.using_method
                || !same_index_keys(ei, di)
                || norm_where(&ei.where_clause) != norm_where(&di.where_clause)
                || !same_key_order(ei, di)
                || !same_with(ei, di)
            {
                let mut entry: Vec<(String, Value)> = vec![
                    ("name".to_string(), Value::string(ei.name.clone())),
                    (
                        "entityUsing".to_string(),
                        Value::string(ei.using_method.clone()),
                    ),
                    (
                        "databaseUsing".to_string(),
                        Value::string(di.using_method.clone()),
                    ),
                    ("entityColumns".to_string(), str_arr(&ei.columns)),
                    ("databaseColumns".to_string(), str_arr(&di.columns)),
                ];
                if di.is_constraint {
                    entry.push(("databaseIsConstraint".to_string(), Value::Bool(true)));
                }
                index_mismatches.push(Value::object(entry));
            }
        }

        // ── foreign key diff (matched by constraint name) ──
        let e_fk_names: std::collections::HashSet<&str> =
            et.foreign_keys.iter().map(|f| f.name.as_str()).collect();
        let d_fk_names: std::collections::HashSet<&str> =
            dt.foreign_keys.iter().map(|f| f.name.as_str()).collect();
        let only_in_entity_fks: Vec<String> = et
            .foreign_keys
            .iter()
            .filter(|f| !d_fk_names.contains(f.name.as_str()))
            .map(|f| f.name.clone())
            .collect();
        let only_in_database_fks: Vec<String> = dt
            .foreign_keys
            .iter()
            .filter(|f| !e_fk_names.contains(f.name.as_str()))
            .map(|f| f.name.clone())
            .collect();
        let mut fk_mismatches: Vec<Value> = Vec::new();
        for ef in &et.foreign_keys {
            let Some(df) = dt.foreign_keys.iter().find(|cand| cand.name == ef.name) else {
                continue;
            };
            let e_ref = format!("{}.{}.{}", ef.ref_schema, ef.ref_table, ef.ref_column);
            let d_ref = format!("{}.{}.{}", df.ref_schema, df.ref_table, df.ref_column);
            if e_ref != d_ref || ef.on_delete != df.on_delete || ef.on_update != df.on_update {
                fk_mismatches.push(Value::object([
                    ("name".to_string(), Value::string(ef.name.clone())),
                    ("entityRef".to_string(), Value::string(e_ref)),
                    ("databaseRef".to_string(), Value::string(d_ref)),
                    (
                        "entityOnDelete".to_string(),
                        if ef.on_delete.is_empty() {
                            Value::Null
                        } else {
                            Value::string(ef.on_delete.clone())
                        },
                    ),
                    (
                        "databaseOnDelete".to_string(),
                        if df.on_delete.is_empty() {
                            Value::Null
                        } else {
                            Value::string(df.on_delete.clone())
                        },
                    ),
                ]));
            }
        }

        let has_content = !only_in_entity_columns.is_empty()
            || !only_in_database_columns.is_empty()
            || !rename.renames.is_empty()
            || !rename.ambiguities.is_empty()
            || !type_mismatches.is_empty()
            || !nullability_mismatches.is_empty()
            || !default_mismatches.is_empty()
            || !only_in_entity_indexes.is_empty()
            || !index_mismatches.is_empty()
            || !only_in_entity_fks.is_empty()
            || !fk_mismatches.is_empty();

        if has_content {
            // likelyRenames wire — databaseColumn first, reference order
            let renames_wire: Vec<Value> = rename
                .renames
                .iter()
                .map(|r| {
                    Value::object([
                        (
                            "databaseColumn".to_string(),
                            Value::string(r.database_column.clone()),
                        ),
                        (
                            "entityColumn".to_string(),
                            Value::string(r.entity_column.clone()),
                        ),
                        ("matchTier".to_string(), Value::Number(r.tier as f64)),
                        (
                            "matchRule".to_string(),
                            Value::string(
                                RENAME_MATCH_RULE_LABELS
                                    .get(r.tier)
                                    .copied()
                                    .unwrap_or("tier_unknown"),
                            ),
                        ),
                        (
                            "reasons".to_string(),
                            Value::Array(
                                r.reasons.iter().map(|x| Value::string(x.clone())).collect(),
                            ),
                        ),
                        (
                            "suggestedSql".to_string(),
                            Value::string(format!(
                                "ALTER TABLE {}.{} RENAME COLUMN {} TO {};",
                                quote_ident(&et.schema),
                                quote_ident(&et.name),
                                quote_ident(&r.database_column),
                                quote_ident(&r.entity_column)
                            )),
                        ),
                    ])
                })
                .collect();
            let ambiguities_wire: Vec<Value> = rename
                .ambiguities
                .iter()
                .map(|a| {
                    Value::object([
                        ("matchTier".to_string(), Value::Number(a.tier as f64)),
                        (
                            "matchRule".to_string(),
                            Value::string(
                                RENAME_MATCH_RULE_LABELS
                                    .get(a.tier)
                                    .copied()
                                    .unwrap_or("tier_unknown"),
                            ),
                        ),
                        (
                            "competingEntityColumns".to_string(),
                            str_arr(&a.competing_entity),
                        ),
                        (
                            "competingDatabaseColumns".to_string(),
                            str_arr(&a.competing_database),
                        ),
                        (
                            "pairs".to_string(),
                            Value::Array(
                                a.pairs
                                    .iter()
                                    .map(|(e, d)| {
                                        Value::object([
                                            ("entityColumn".to_string(), Value::string(e.clone())),
                                            (
                                                "databaseColumn".to_string(),
                                                Value::string(d.clone()),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ])
                })
                .collect();

            let mut entry: Vec<(String, Value)> = vec![
                (
                    "onlyInEntityColumns".to_string(),
                    str_arr(&only_in_entity_columns),
                ),
                (
                    "onlyInDatabaseColumns".to_string(),
                    str_arr(&only_in_database_columns),
                ),
                ("likelyRenames".to_string(), Value::Array(renames_wire)),
            ];
            if rename.user_review_required {
                entry.push((
                    "renameHeuristicUserReviewRequired".to_string(),
                    Value::Bool(true),
                ));
                entry.push((
                    "renameHeuristicAmbiguities".to_string(),
                    Value::Array(ambiguities_wire),
                ));
            }
            entry.extend([
                ("typeMismatches".to_string(), Value::Array(type_mismatches)),
                (
                    "nullabilityMismatches".to_string(),
                    Value::Array(nullability_mismatches),
                ),
                (
                    "defaultMismatches".to_string(),
                    Value::Array(default_mismatches),
                ),
                (
                    "onlyInEntityIndexes".to_string(),
                    str_arr(&only_in_entity_indexes),
                ),
                (
                    "onlyInDatabaseIndexes".to_string(),
                    str_arr(&only_in_database_indexes),
                ),
                (
                    "indexMismatches".to_string(),
                    Value::Array(index_mismatches),
                ),
                (
                    "onlyInEntityForeignKeys".to_string(),
                    str_arr(&only_in_entity_fks),
                ),
                (
                    "onlyInDatabaseForeignKeys".to_string(),
                    str_arr(&only_in_database_fks),
                ),
                (
                    "foreignKeyMismatches".to_string(),
                    Value::Array(fk_mismatches),
                ),
            ]);
            table_entries.push((key.clone(), Value::object(entry)));
        }
    }

    // ISO-8601 millisecond UTC — the JS toISOString shape; consumers
    // normalize the clock away (noise, never contract) but the stamp is
    // the honest mirror of the reference.
    let now = time::OffsetDateTime::now_utc();
    let generated_at = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    );

    let mut top: Vec<(String, Value)> = vec![
        ("version".to_string(), Value::Number(2.0)),
        ("generatedAt".to_string(), Value::string(generated_at)),
        (
            "onlyInEntityTables".to_string(),
            str_arr(&only_in_entity_tables),
        ),
        (
            "onlyInDatabaseTables".to_string(),
            str_arr(&only_in_database_tables),
        ),
    ];
    if any_rename_review {
        top.push((
            "renameHeuristicUserReviewRequired".to_string(),
            Value::Bool(true),
        ));
        top.push((
            "renameHeuristicAgentInstruction".to_string(),
            Value::string(RENAME_HEURISTIC_AGENT_INSTRUCTION),
        ));
    }
    let tables_obj: Vec<(String, Value)> = table_entries;
    top.push(("tables".to_string(), Value::object(tables_obj)));
    Value::object(top)
}

// ─── emit-sql-patch.ts mirror ──────────────────────────────────────────────

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn column_type_ddl(c: &SnapColumn) -> String {
    if c.is_identity {
        return "bigint generated always as identity".to_string();
    }
    let t = c.data_type.trim();
    if t.is_empty() {
        "text".to_string()
    } else {
        t.to_string()
    }
}

fn default_clause(c: &SnapColumn) -> String {
    match &c.default_sql {
        Some(d) if !c.is_identity => format!(" DEFAULT {d}"),
        _ => String::new(),
    }
}

fn null_clause(c: &SnapColumn) -> String {
    if c.nullable == Some(true) {
        return String::new();
    }
    if c.nullable == Some(false) {
        return " NOT NULL".to_string();
    }
    if c.is_primary_key || c.is_unique {
        return " NOT NULL".to_string();
    }
    String::new()
}

fn slugify_ident(s: &str) -> String {
    // reference: `.replace(/[^a-zA-Z0-9_]/g, "_").replace(/_+/g, "_")` —
    // every non-word char becomes an underscore, then runs collapse; a
    // trailing underscore is never stripped. Then a 63-unit slice, "uq" fallback.
    let mut out = String::new();
    let mut last_underscore = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            last_underscore = false;
        } else if !last_underscore {
            out.push('_');
            last_underscore = true;
        }
    }
    let truncated: String = out.chars().take(63).collect();
    if truncated.is_empty() {
        "uq".to_string()
    } else {
        truncated
    }
}

fn index_ddl(ix: &SnapIndex, schema: &str, table: &str, concurrently: bool) -> String {
    let fq = format!("{}.{}", quote_ident(schema), quote_ident(table));
    // expression keys emit verbatim parenthesized BEFORE the plain column
    // keys; canonical key rendering matches pg_get_indexdef: ASC bare,
    // DESC printed, NULLS FIRST only on asc keys, NULLS LAST only on desc.
    let mut keys: Vec<String> = ix.expressions.iter().map(|e| format!("({e})")).collect();
    keys.extend(ix.columns.iter().enumerate().map(|(i, c)| {
        let mut s = match &ix.opclass {
            Some(op) => format!("{} {}", quote_ident(c), op),
            None => quote_ident(c),
        };
        let sort = ix.sort.get(i).and_then(|x| x.clone());
        let nulls = ix.nulls.get(i).and_then(|x| x.clone());
        if sort.as_deref() == Some("desc") {
            s.push_str(" DESC");
        }
        if nulls.as_deref() == Some("first") && sort.as_deref() != Some("desc") {
            s.push_str(" NULLS FIRST");
        }
        if nulls.as_deref() == Some("last") && sort.as_deref() == Some("desc") {
            s.push_str(" NULLS LAST");
        }
        s
    }));
    let unique = if ix.is_unique { "UNIQUE " } else { "" };
    let using = if ix.using_method == "btree" {
        String::new()
    } else {
        format!(" USING {}", ix.using_method)
    };
    let nnd = if ix.is_unique && ix.nulls_not_distinct {
        " NULLS NOT DISTINCT"
    } else {
        ""
    };
    let with_clause = match &ix.with_storage {
        Some(entries) if !entries.is_empty() => format!(
            " WITH ({})",
            entries
                .iter()
                .map(|(k, v)| format!("{k}='{v}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => String::new(),
    };
    let where_clause = match &ix.where_clause {
        Some(w) => format!(" WHERE {w}"),
        None => String::new(),
    };
    let conc = if concurrently { " CONCURRENTLY" } else { "" };
    format!(
        "CREATE {unique}INDEX{conc} IF NOT EXISTS {} ON {fq}{using} ({}){nnd}{with_clause}{where_clause};",
        quote_ident(&slugify_ident(&ix.name)),
        keys.join(", ")
    )
}

fn fk_action_sql(action: &str) -> String {
    match action {
        "restrict" => "RESTRICT".to_string(),
        "cascade" => "CASCADE".to_string(),
        "set_null" => "SET NULL".to_string(),
        "set_default" => "SET DEFAULT".to_string(),
        "no_action" => "NO ACTION".to_string(),
        other => other.to_uppercase(),
    }
}

fn partition_setup_sql(t: &SnapTable) -> Vec<String> {
    let p = t.partition.as_ref().expect("partition present");
    let fq = format!("{}.{}", t.schema, t.name);
    let premake = match p.premake {
        Some(n) => format!(", p_premake => {}", n as i64),
        None => String::new(),
    };
    let mut lines = vec![format!(
        "SELECT partman.create_parent('{fq}', '{}', '{}', 'range'{premake});",
        p.column, p.interval
    )];
    let mut sets: Vec<String> = Vec::new();
    if let Some(r) = &t.retention {
        sets.push(format!("retention = '{}'", r.duration));
    }
    sets.push(format!("retention_keep_table = {}", p.keep_table));
    lines.push(format!(
        "UPDATE partman.part_config SET {} WHERE parent_table = '{fq}';",
        sets.join(", ")
    ));
    lines
}

fn create_table_sql(t: &SnapTable) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let fq = format!("{}.{}", quote_ident(&t.schema), quote_ident(&t.name));
    let mut cols: Vec<&SnapColumn> = t.columns.iter().map(|(_, c)| c).collect();
    cols.sort_by_key(|c| c.ordinal);
    let mut parts: Vec<String> = Vec::new();
    for c in &cols {
        parts.push(format!(
            "  {} {}{}{}",
            quote_ident(&c.name),
            column_type_ddl(c),
            default_clause(c),
            null_clause(c)
        ));
    }
    let mut pk_cols: Vec<String> = cols
        .iter()
        .filter(|c| c.is_primary_key)
        .map(|c| c.name.clone())
        .collect();
    if let Some(p) = &t.partition
        && !pk_cols.contains(&p.column)
    {
        pk_cols.push(p.column.clone());
    }
    if !pk_cols.is_empty() {
        parts.push(format!(
            "  PRIMARY KEY ({})",
            pk_cols
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for f in &t.foreign_keys {
        parts.push(format!(
            "  CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {}.{} ({}) ON DELETE {} ON UPDATE {}",
            quote_ident(&slugify_ident(&f.name)),
            quote_ident(&f.column),
            quote_ident(&f.ref_schema),
            quote_ident(&f.ref_table),
            quote_ident(&f.ref_column),
            fk_action_sql(&f.on_delete),
            fk_action_sql(&f.on_update)
        ));
    }
    lines.push(format!("CREATE TABLE IF NOT EXISTS {fq} ("));
    lines.push(parts.join(",\n"));
    lines.push(format!(
        "){};",
        match &t.partition {
            Some(p) => format!(" PARTITION BY RANGE ({})", quote_ident(&p.column)),
            None => String::new(),
        }
    ));
    lines
}

// ─── wire-diff accessors — the diff Value is the canonical representation ──

fn diff_str_list(v: &Value, key: &str) -> Vec<String> {
    obj_get(v, key)
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().filter_map(mstr).collect())
        .unwrap_or_default()
}

fn diff_tables(v: &Value) -> Vec<(String, Value)> {
    obj_get(v, "tables")
        .and_then(|t| t.as_object())
        .map(|o| {
            o.iter()
                .map(|(k, val)| (k.to_string(), val.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// buildSqlPatchFromMetaDiff mirror — full plane: new-table safe section,
/// CONCURRENTLY no-transaction segment, review section (renames, type/
/// nullability/default alters, index redefinitions, FK adds), DB-only
/// warnings. Consumes the canonical wire diff.
pub fn build_sql_patch(snap: &Snapshot, diff: &Value) -> String {
    let mut safe: Vec<String> = Vec::new();
    let mut notx: Vec<String> = Vec::new();
    let mut review: Vec<String> = Vec::new();
    let mut warns: Vec<String> = Vec::new();

    let needs_pgcrypto = snap.tables.iter().any(|(_, t)| {
        t.columns.iter().any(|(_, c)| {
            c.default_sql
                .as_deref()
                .is_some_and(|d| d.contains("gen_random_uuid()"))
        })
    });
    let needs_uuid_ossp = snap.tables.iter().any(|(_, t)| {
        t.columns.iter().any(|(_, c)| {
            c.default_sql
                .as_deref()
                .is_some_and(|d| d.contains("uuid_generate_v4()"))
        })
    });
    if needs_pgcrypto {
        safe.push("CREATE EXTENSION IF NOT EXISTS \"pgcrypto\";".to_string());
        safe.push(String::new());
    } else if needs_uuid_ossp {
        safe.push("CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\";".to_string());
        safe.push(String::new());
    }

    for table_key in &diff_str_list(diff, "onlyInEntityTables") {
        let Some(t) = snap.tables.get(table_key) else {
            continue;
        };

        if t.schema != "public" {
            safe.push(format!(
                "CREATE SCHEMA IF NOT EXISTS {};",
                quote_ident(&t.schema)
            ));
            safe.push(String::new());
        }
        safe.extend(create_table_sql(t));
        safe.push(String::new());

        if t.partition.is_some() {
            safe.extend(partition_setup_sql(t));
            safe.push(String::new());
        }

        for ix in &t.indexes {
            safe.push(index_ddl(ix, &t.schema, &t.name, false));
        }
        safe.push(String::new());

        if t.is_auditable {
            let audit_name = format!("{}_audit", t.name);
            let fq_audit = format!("{}.{}", quote_ident(&t.schema), quote_ident(&audit_name));
            let fq_audit_reg = format!("{}.{}", t.schema, audit_name);
            let has_surrogate_id = t.columns.get("id").is_some();
            let audit_retention = t
                .audit_retention
                .clone()
                .unwrap_or_else(|| "12 months".to_string());
            safe.push(format!("CREATE TABLE IF NOT EXISTS {fq_audit} ("));
            safe.push("  \"uuid\" uuid NOT NULL DEFAULT uuidv7(),".to_string());
            if has_surrogate_id {
                safe.push("  \"entity_id\" bigint NOT NULL,".to_string());
            }
            for line in [
                "  \"entity_uuid\" uuid NOT NULL,".to_string(),
                "  \"action\" text NOT NULL,".to_string(),
                "  \"changed_at\" timestamptz NOT NULL,".to_string(),
                "  \"changed_by\" text NOT NULL DEFAULT 'system',".to_string(),
                "  \"version\" integer NOT NULL,".to_string(),
                "  \"delta\" jsonb NOT NULL,".to_string(),
                "  PRIMARY KEY (\"uuid\", \"changed_at\")".to_string(),
                ") PARTITION BY RANGE (\"changed_at\");".to_string(),
                String::new(),
                format!(
                    "SELECT partman.create_parent('{fq_audit_reg}', 'changed_at', '1 month', 'range');"
                ),
                format!(
                    "UPDATE partman.part_config SET retention = '{audit_retention}', retention_keep_table = false WHERE parent_table = '{fq_audit_reg}';"
                ),
                String::new(),
                format!(
                    "CREATE INDEX IF NOT EXISTS {} ON {fq_audit} (\"entity_uuid\");",
                    quote_ident(&format!("{audit_name}_entity_uuid_idx"))
                ),
                format!(
                    "CREATE INDEX IF NOT EXISTS {} ON {fq_audit} (\"action\");",
                    quote_ident(&format!("{audit_name}_action_idx"))
                ),
                String::new(),
            ] {
                safe.push(line);
            }
        }
    }

    // ── existing tables — safe adds, concurrent indexes, review, warns ────
    let diff_review_required =
        obj_get(diff, "renameHeuristicUserReviewRequired").and_then(mbool) == Some(true);
    for (table_key, tab) in diff_tables(diff) {
        let Some(tmeta) = snap.tables.get(&table_key) else {
            continue;
        };
        let fq = format!(
            "{}.{}",
            quote_ident(&tmeta.schema),
            quote_ident(&tmeta.name)
        );
        let table_review =
            obj_get(&tab, "renameHeuristicUserReviewRequired").and_then(mbool) == Some(true);

        for col in diff_str_list(&tab, "onlyInEntityColumns") {
            let Some(cmeta) = tmeta.columns.get(&col) else {
                continue;
            };
            safe.push(format!(
                "ALTER TABLE {fq} ADD COLUMN IF NOT EXISTS {} {}{}{};",
                quote_ident(&col),
                column_type_ddl(cmeta),
                default_clause(cmeta),
                null_clause(cmeta)
            ));
            if cmeta.is_primary_key {
                warns.push(format!(
                    "-- WARN: PK column \"{col}\" added; ensure table/backfill before relying on NOT NULL + PK"
                ));
            }
        }

        // new indexes on existing tables → CONCURRENTLY in the no-transaction segment
        for name in diff_str_list(&tab, "onlyInEntityIndexes") {
            let Some(ix) = tmeta.indexes.iter().find(|i| i.name == name) else {
                continue;
            };
            notx.push(index_ddl(ix, &tmeta.schema, &tmeta.name, true));
        }

        let renames: Vec<Value> = obj_get(&tab, "likelyRenames")
            .and_then(|r| r.as_array())
            .map(|a| a.to_vec())
            .unwrap_or_default();
        if !renames.is_empty() {
            review.push(String::new());
            if table_review || diff_review_required {
                review.push(
                    "/* Heuristic RENAME — ambiguity detected; uncomment after choice:".to_string(),
                );
                for r in &renames {
                    if let Some(sql) = obj_get(r, "suggestedSql").and_then(mstr) {
                        review.push(format!("-- {sql}"));
                    }
                }
                review.push("*/".to_string());
            } else {
                review.push("-- Heuristic renames (no ambiguity flag on this table):".to_string());
                for r in &renames {
                    if let Some(sql) = obj_get(r, "suggestedSql").and_then(mstr) {
                        review.push(sql);
                    }
                }
            }
            review.push(String::new());
        }

        if let Some(mismatches) = obj_get(&tab, "typeMismatches").and_then(|m| m.as_array()) {
            for m in mismatches {
                let col = obj_get(m, "column").and_then(mstr).unwrap_or_default();
                // entityPgType — the type term without identity handling
                let target = tmeta
                    .columns
                    .get(&col)
                    .map(|c| {
                        let t = c.data_type.trim();
                        if t.is_empty() {
                            "text".to_string()
                        } else {
                            t.to_string()
                        }
                    })
                    .unwrap_or_else(|| "text".to_string());
                let e_comp = obj_get(m, "entityComparable")
                    .and_then(mstr)
                    .unwrap_or_default();
                let d_comp = obj_get(m, "databaseComparable")
                    .and_then(mstr)
                    .unwrap_or_default();
                review.push(format!(
                    "-- REVIEW type change \"{col}\" entity≈{e_comp} db≈{d_comp} (may rewrite the table)"
                ));
                review.push(format!(
                    "ALTER TABLE {fq} ALTER COLUMN {} TYPE {target};",
                    quote_ident(&col)
                ));
            }
        }
        if let Some(mismatches) = obj_get(&tab, "nullabilityMismatches").and_then(|m| m.as_array())
        {
            for m in mismatches {
                let col = obj_get(m, "column").and_then(mstr).unwrap_or_default();
                let entity_nullable = obj_get(m, "entityNullable").and_then(mbool);
                let op = if entity_nullable == Some(false) {
                    "SET NOT NULL"
                } else {
                    "DROP NOT NULL"
                };
                let d_null = obj_get(m, "databaseNullable").and_then(mbool);
                let fmt_bool = |b: Option<bool>| match b {
                    Some(v) => v.to_string(),
                    None => "null".to_string(),
                };
                review.push(format!(
                    "-- REVIEW nullability \"{col}\" entity={} db={} (SET NOT NULL fails on existing NULLs)",
                    fmt_bool(entity_nullable),
                    fmt_bool(d_null)
                ));
                review.push(format!(
                    "ALTER TABLE {fq} ALTER COLUMN {} {op};",
                    quote_ident(&col)
                ));
            }
        }
        // column DEFAULTs — catalog-only operation; the authored entity
        // expression emits verbatim, never the normalized comparison key.
        if let Some(mismatches) = obj_get(&tab, "defaultMismatches").and_then(|m| m.as_array()) {
            for m in mismatches {
                let col = obj_get(m, "column").and_then(mstr).unwrap_or_default();
                let authored = tmeta.columns.get(&col).and_then(|c| c.default_sql.clone());
                let d_def = obj_get(m, "databaseDefault").and_then(mstr);
                let d_repr = d_def.unwrap_or_else(|| "(none)".to_string());
                match authored {
                    None => {
                        review.push(format!("-- drop default \"{col}\" (db={d_repr})"));
                        review.push(format!(
                            "ALTER TABLE {fq} ALTER COLUMN {} DROP DEFAULT;",
                            quote_ident(&col)
                        ));
                    }
                    Some(authored_sql) => {
                        review.push(format!(
                            "-- set default \"{col}\" → {authored_sql} (db={d_repr})"
                        ));
                        review.push(format!(
                            "ALTER TABLE {fq} ALTER COLUMN {} SET DEFAULT {authored_sql};",
                            quote_ident(&col)
                        ));
                    }
                }
            }
        }

        // index redefinitions: same name, different definition → DROP + CREATE
        if let Some(mismatches) = obj_get(&tab, "indexMismatches").and_then(|m| m.as_array()) {
            for m in mismatches {
                let name = obj_get(m, "name").and_then(mstr).unwrap_or_default();
                let Some(ix) = tmeta.indexes.iter().find(|i| i.name == name) else {
                    continue;
                };
                let is_constraint =
                    obj_get(m, "databaseIsConstraint").and_then(mbool) == Some(true);
                let drop = if is_constraint {
                    format!(
                        "ALTER TABLE {fq} DROP CONSTRAINT IF EXISTS {};",
                        quote_ident(&name)
                    )
                } else {
                    format!(
                        "DROP INDEX IF EXISTS {}.{};",
                        quote_ident(&tmeta.schema),
                        quote_ident(&name)
                    )
                };
                let e_using = obj_get(m, "entityUsing")
                    .and_then(mstr)
                    .unwrap_or_else(|| "null".to_string());
                let d_using = obj_get(m, "databaseUsing")
                    .and_then(mstr)
                    .unwrap_or_else(|| "null".to_string());
                let e_cols = diff_str_list(m, "entityColumns").join(",");
                let d_cols = diff_str_list(m, "databaseColumns").join(",");
                review.push(format!(
                    "-- REVIEW index \"{name}\" redefined (entity using={e_using} cols={e_cols} vs db using={d_using} cols={d_cols})"
                ));
                review.push(drop);
                review.push(index_ddl(ix, &tmeta.schema, &tmeta.name, false));
            }
        }

        // FK adds on existing tables → review
        for name in diff_str_list(&tab, "onlyInEntityForeignKeys") {
            let Some(f) = tmeta.foreign_keys.iter().find(|x| x.name == name) else {
                continue;
            };
            review.push(format!(
                "-- REVIEW new foreign key \"{name}\" on existing table"
            ));
            review.push(format!(
                "ALTER TABLE {fq} ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {}.{} ({}) ON DELETE {} ON UPDATE {};",
                quote_ident(&slugify_ident(&f.name)),
                quote_ident(&f.column),
                quote_ident(&f.ref_schema),
                quote_ident(&f.ref_table),
                quote_ident(&f.ref_column),
                fk_action_sql(&f.on_delete),
                fk_action_sql(&f.on_update)
            ));
        }

        for col in diff_str_list(&tab, "onlyInDatabaseColumns") {
            warns.push(format!(
                "-- WARN: DB-only column \"{col}\" on {table_key} — not dropped"
            ));
        }
        for name in diff_str_list(&tab, "onlyInDatabaseIndexes") {
            warns.push(format!(
                "-- WARN: DB-only index \"{name}\" on {table_key} — not dropped"
            ));
        }
        for name in diff_str_list(&tab, "onlyInDatabaseForeignKeys") {
            warns.push(format!(
                "-- WARN: DB-only foreign key \"{name}\" on {table_key} — not dropped"
            ));
        }
    }

    for table_key in diff_str_list(diff, "onlyInDatabaseTables") {
        warns.push(format!(
            "-- WARN: table only in database: {table_key} — not dropped"
        ));
    }

    // ── assembly — header + sections, then the reference newline collapse ──
    let generated_at = obj_get(diff, "generatedAt")
        .and_then(mstr)
        .unwrap_or_default();
    let mut header: Vec<String> = vec!["-- Primebrick: entity → database patch".to_string()];
    let has_review = !review.is_empty() || diff_review_required;
    if has_review {
        header.push("-- pb:requires-review".to_string());
    }
    if !notx.is_empty() {
        header.push("-- pb:segments".to_string());
    }
    header.push(format!("-- generatedAt: {generated_at}"));
    header.push(String::new());
    if diff_review_required {
        header.push("-- WARN: renameHeuristicUserReviewRequired — ambiguous renames commented below; resolve before approval.".to_string());
        header.push(String::new());
    }

    let mut out: Vec<String> = header;
    out.extend(safe);
    if !notx.is_empty() {
        out.push("-- pb:begin-no-transaction".to_string());
        out.extend(notx);
        out.push("-- pb:end-no-transaction".to_string());
        out.push(String::new());
    }
    if !review.is_empty() {
        out.push("-- ── review section (runs only after approval) ──".to_string());
        out.extend(review);
        out.push(String::new());
    }
    if !warns.is_empty() {
        out.extend(warns);
    }

    let joined = out.join("\n");
    // `.replace(/\n{3,}/g, "\n\n")` then `.trimEnd() + "\n"` — byte-exact.
    let mut collapsed = String::with_capacity(joined.len());
    let mut run = 0usize;
    for ch in joined.chars() {
        if ch == '\n' {
            run += 1;
            if run <= 2 {
                collapsed.push(ch);
            }
        } else {
            run = 0;
            collapsed.push(ch);
        }
    }
    let trimmed = collapsed.trim_end();
    format!("{trimmed}\n")
}

// ─── the pipeline entry — emitPatchFromDecls mirror ────────────────────────

pub fn emit_patch_from_decls(decls: &[Value]) -> Result<String, DeriveError> {
    let mut metas: Vec<Value> = Vec::new();
    for doc in decls {
        let spec = materialize_decl(doc)?;
        let meta = derive_persistence_meta(&spec)?;
        metas.push(meta);
    }
    let snap = build_entity_snapshot(&metas)?;
    // the creation plane IS the general compare against the empty database
    // document — one code path, never two copies; the per-table deep loop
    // never executes because no key is shared (reference doctrine: the
    // synthetic empty database is the creation contract).
    let empty_db = Value::object([
        ("version".to_string(), Value::Number(1.0)),
        ("generatedAt".to_string(), Value::string("NORMALIZED")),
        ("source".to_string(), Value::string("database")),
        ("tables".to_string(), Value::object([])),
    ]);
    let diff = compare_snapshots(&snap, &empty_db);
    // the creation surface pins generatedAt NORMALIZED — the extraction
    // boundary normalizes the volatile clock, the patch inherits the value
    // from the diff exactly like the reference emission reads diff.generatedAt.
    let diff = match diff {
        Value::Object(obj) => {
            let mut pairs: Vec<(String, Value)> = Vec::new();
            for (k, v) in obj.iter() {
                if k == "generatedAt" {
                    pairs.push(("generatedAt".to_string(), Value::string("NORMALIZED")));
                } else {
                    pairs.push((k.to_string(), v.clone()));
                }
            }
            Value::object(pairs)
        }
        other => other,
    };
    Ok(build_sql_patch(&snap, &diff))
}
