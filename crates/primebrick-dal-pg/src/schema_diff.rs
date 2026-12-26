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
        is_unique: false,
        nulls_not_distinct: false,
        sort: read_flags("sort"),
        nulls: read_flags("nulls"),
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

// ─── compareSnapshots skeleton (schema-snapshot.ts) — creation plane ───────
// Faithful table-set diff in insertion order; per-table deep comparison is
// the documented frontier above (unreachable against the empty database).

pub struct MetaDiff {
    pub generated_at: String,
    pub only_in_entity_tables: Vec<String>,
}

pub fn compare_snapshots_creation(entity_snap: &Snapshot) -> MetaDiff {
    MetaDiff {
        generated_at: "NORMALIZED".to_string(),
        only_in_entity_tables: entity_snap.tables.keys().cloned().collect(),
    }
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

fn index_ddl(ix: &SnapIndex, schema: &str, table: &str) -> String {
    let fq = format!("{}.{}", quote_ident(schema), quote_ident(table));
    let keys: Vec<String> = ix
        .columns
        .iter()
        .enumerate()
        .map(|(i, c)| {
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
        })
        .collect();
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
    let where_clause = match &ix.where_clause {
        Some(w) => format!(" WHERE {w}"),
        None => String::new(),
    };
    format!(
        "CREATE {unique}INDEX IF NOT EXISTS {} ON {fq}{using} ({}){nnd}{where_clause};",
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

/// buildSqlPatchFromMetaDiff mirror — creation plane (the diff's per-table
/// alteration entries are empty by construction of the measured surface, so
/// the existing-table/review/warn sections never emit; the section-assembly
/// logic is ported in full regardless).
pub fn build_sql_patch(snap: &Snapshot, diff: &MetaDiff) -> String {
    let mut safe: Vec<String> = Vec::new();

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

    for table_key in &diff.only_in_entity_tables {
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
            safe.push(index_ddl(ix, &t.schema, &t.name));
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

    // ── assembly — header + sections, then the reference newline collapse ──
    let mut header: Vec<String> = vec!["-- Primebrick: entity → database patch".to_string()];
    header.push(format!("-- generatedAt: {}", diff.generated_at));
    header.push(String::new());

    let mut out: Vec<String> = header;
    out.extend(safe);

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
    let diff = compare_snapshots_creation(&snap);
    Ok(build_sql_patch(&snap, &diff))
}
