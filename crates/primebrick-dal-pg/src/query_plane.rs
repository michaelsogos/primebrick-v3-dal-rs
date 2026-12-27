//! query_plane.rs — the SELECT half of the rust dal: semantic query
//! construction for the entity-service composition layer (RS-W25).
//!
//! Byte-faithful port of the python query_plane (itself the mirror of the TS
//! query-builder semantics). This is NOT a byte-exact SQL transcription
//! surface — the entity-list-composition golden measures OUTCOMES on live
//! PG, never statement text. What must be exact is the SEMANTICS:
//!
//!   - ILIKE/LIKE always render `ESCAPE '#'`; a non-text column CASTs to text
//!     (PG has no ~~* for uuid/timestamptz/int8) — uuid hardcoded cast-needing.
//!   - `!=`/`<>` are null-inclusive: (x IS NULL OR x != ...).
//!   - IN expands positional params; BETWEEN two; IS/IS NOT only NULL/TRUE/FALSE.
//!   - deleted composition: EXCLUDED → deleted_at IS NULL, ONLY → IS NOT NULL.
//!   - paging: COUNT(*) OVER() window + LIMIT/OFFSET.
//!
//! The rust divergence from the python param style is transport-only:
//! psycopg binds `%s` positional type-unknown; tokio-postgres binds `$N`
//! numbered strictly-typed — the params vector carries (value, pg_type)
//! pairs so the caller binds type-exact per target column (executor
//! bind_typed), the SEMANTICS identical.

use primebrick_core::Value;

/// core TEXTLIKE_PG_TYPES (columns.ts) — the meta derivation vocabulary.
pub const TEXTLIKE_PG_TYPES: [&str; 8] = [
    "character varying",
    "varchar",
    "character",
    "char",
    "text",
    "citext",
    "name",
    "uuid",
];

/// pg types the ILIKE path renders WITHOUT a text cast — mirrors the
/// query-builder regex-safe family. NOTE: distinct vocabulary from
/// TEXTLIKE_PG_TYPES (which ADMITS uuid); the cast decision hardcodes uuid
/// as cast-needing.
const LIKE_SAFE_TYPES: [&str; 8] = [
    "text",
    "varchar",
    "character varying",
    "character",
    "char",
    "bpchar",
    "citext",
    "name",
];

/// `varchar(200)` → `varchar` — the parenthesized-length strip both
/// reference vocabularies apply before membership tests.
pub fn normalize_pg_type(pg_type: &str) -> String {
    let stripped = match pg_type.find('(') {
        Some(idx) => &pg_type[..idx],
        None => pg_type,
    };
    stripped.trim().to_lowercase()
}

pub fn is_textlike_pg_type(pg_type: Option<&str>) -> bool {
    match pg_type {
        Some(t) => TEXTLIKE_PG_TYPES.contains(&normalize_pg_type(t).as_str()),
        None => false,
    }
}

/// query-builder likeNeedsTextCast — uuid always; unknown types never;
/// anything outside the regex-safe family casts.
pub fn like_needs_text_cast(key: &str, pg_type: Option<&str>) -> bool {
    if key == "uuid" {
        return true;
    }
    match pg_type {
        None => false,
        Some(t) => !LIKE_SAFE_TYPES.contains(&normalize_pg_type(t).as_str()),
    }
}

pub fn quote_ident(part: &str) -> String {
    format!("\"{}\"", part.replace('"', "\"\""))
}

// ─── filter expression nodes — the rust mirror of the reference Filter DSL ──

#[derive(Debug, Clone)]
pub enum FilterExpr {
    /// ("field_value", key, op, value, connector)
    Fv {
        key: String,
        op: String,
        value: Value,
        connector: String,
    },
    /// ("group", [exprs], connector)
    Group {
        exprs: Vec<FilterExpr>,
        connector: String,
    },
    /// ("raw", left, op, right)
    Raw {
        left: String,
        op: String,
        right: String,
    },
    /// ("expr", left_sql, op, right_sql, right_params) — the joined-name
    /// search shape: raw SQL both sides, params carried for the right side.
    /// Params bind as TEXT (the needle is always text).
    Expr {
        left_sql: String,
        op: String,
        right_sql: String,
        right_params: Vec<Value>,
    },
}

pub fn fv(key: &str, op: &str, value: Value, connector: &str) -> FilterExpr {
    FilterExpr::Fv {
        key: key.to_string(),
        op: op.to_string(),
        value,
        connector: connector.to_string(),
    }
}

pub fn group(exprs: Vec<FilterExpr>, connector: &str) -> FilterExpr {
    FilterExpr::Group {
        exprs,
        connector: connector.to_string(),
    }
}

pub fn raw(left: &str, op: &str, right: &str) -> FilterExpr {
    FilterExpr::Raw {
        left: left.to_string(),
        op: op.to_string(),
        right: right.to_string(),
    }
}

/// one typed parameter slot — the value plus the pg type of the column it
/// binds against (None = text default, e.g. ILIKE needles).
pub type TypedParams = Vec<(Value, Option<String>)>;

/// the composed SELECT — statement text plus its ordered typed params.
pub type ComposedSelect = (String, TypedParams);

/// Parameter collection. Numbering is `$1..$n` in insertion order, the
/// tokio-postgres contract.
pub struct ParamWriter {
    pub params: TypedParams,
}

impl ParamWriter {
    pub fn new() -> Self {
        ParamWriter { params: Vec::new() }
    }

    pub fn add(&mut self, value: Value, pg_type: Option<String>) -> String {
        self.params.push((value, pg_type));
        format!("${}", self.params.len())
    }
}

impl Default for ParamWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// Render one filter expression node to SQL. `pg_type_of(key)` resolves the
/// column's base pg type for the ILIKE cast decision AND the param typing.
pub fn render_filter(
    expr: &FilterExpr,
    pg_type_of: &(dyn Fn(&str) -> Option<String> + Send + Sync),
    w: &mut ParamWriter,
    base_ref: &str,
) -> Result<String, String> {
    match expr {
        FilterExpr::Raw { left, op, right } => Ok(format!("{left} {op} {right}")),
        FilterExpr::Group { exprs, connector } => {
            let mut parts = Vec::new();
            for e in exprs {
                parts.push(render_filter(e, pg_type_of, w, base_ref)?);
            }
            Ok(format!("({})", parts.join(&format!(" {connector} "))))
        }
        FilterExpr::Expr {
            left_sql,
            op,
            right_sql,
            right_params,
        } => {
            // the right_sql carries `%s`-style slots in the reference — the
            // rust port substitutes numbered placeholders positionally.
            let mut sql = right_sql.clone();
            for p in right_params {
                let numbered = w.add(p.clone(), None);
                sql = sql.replacen("%s", &numbered, 1);
            }
            Ok(format!("{left_sql} {op} {sql}"))
        }
        FilterExpr::Fv { key, op, value, .. } => {
            let col_ref = format!("{base_ref}.{}", quote_ident(key));
            let pg_type = pg_type_of(key);
            let left = if (op == "ILIKE" || op == "LIKE")
                && like_needs_text_cast(key, pg_type.as_deref())
            {
                format!("CAST({col_ref} AS text)")
            } else {
                col_ref.clone()
            };
            match op.as_str() {
                "IN" | "NOT IN" => {
                    let arr = match value {
                        Value::Array(items) => items.clone(),
                        other => vec![other.clone()],
                    };
                    let mut placeholders = Vec::new();
                    for v in arr {
                        placeholders.push(w.add(v, pg_type.clone()));
                    }
                    Ok(format!("{left} {op} ({})", placeholders.join(", ")))
                }
                "BETWEEN" => {
                    let arr = match value {
                        Value::Array(items) => items.clone(),
                        other => vec![other.clone()],
                    };
                    if arr.len() == 2 {
                        let a = w.add(arr[0].clone(), pg_type.clone());
                        let b = w.add(arr[1].clone(), pg_type);
                        Ok(format!("{left} BETWEEN {a} AND {b}"))
                    } else {
                        Err(format!(
                            "BETWEEN operator requires exactly 2 values, got {}",
                            arr.len()
                        ))
                    }
                }
                "IS" | "IS NOT" => match value {
                    Value::Null => Ok(format!("{left} {op} NULL")),
                    Value::Bool(true) => Ok(format!("{left} {op} TRUE")),
                    Value::Bool(false) => Ok(format!("{left} {op} FALSE")),
                    other => Err(format!(
                        "IS/IS NOT only supports null/boolean (got {other:?})"
                    )),
                },
                "ILIKE" | "LIKE" => {
                    let slot = w.add(value.clone(), None);
                    Ok(format!("{left} {op} {slot} ESCAPE '#'"))
                }
                "!=" | "<>" => {
                    let slot = w.add(value.clone(), pg_type);
                    Ok(format!("({left} IS NULL OR {left} {op} {slot})"))
                }
                _ => {
                    let slot = w.add(value.clone(), pg_type);
                    Ok(format!("{left} {op} {slot}"))
                }
            }
        }
    }
}

/// deleted composition first, then the filter chain — mirrors renderWhere:
/// top-level filters join by their own operand (AND in practice).
pub fn render_where(
    filters: &[FilterExpr],
    deleted_mode: &str,
    has_deleted_at: bool,
    w: &mut ParamWriter,
    pg_type_of: &(dyn Fn(&str) -> Option<String> + Send + Sync),
    base_ref: &str,
) -> Result<Vec<String>, String> {
    let mut where_parts: Vec<String> = Vec::new();
    if has_deleted_at {
        let col = format!("{base_ref}.{}", quote_ident("deleted_at"));
        match deleted_mode {
            "ONLY" => where_parts.push(format!("{col} IS NOT NULL")),
            "EXCLUDED" => where_parts.push(format!("{col} IS NULL")),
            _ => {}
        }
    }
    if !filters.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        for (i, f) in filters.iter().enumerate() {
            let part = render_filter(f, pg_type_of, w, base_ref)?;
            if i == 0 {
                parts.push(part);
            } else {
                // the reference reads the operand off field_value nodes only
                // — groups always chain AND (their connector is INNER).
                let operand = match f {
                    FilterExpr::Fv { connector, .. } => connector.clone(),
                    _ => "AND".to_string(),
                };
                parts.push(format!("{operand} {part}"));
            }
        }
        if !parts.is_empty() {
            let mut expr = parts[0].clone();
            for p in &parts[1..] {
                expr.push(' ');
                expr.push_str(p);
            }
            if !expr.trim().is_empty() {
                where_parts.push(expr);
            }
        }
    }
    Ok(where_parts)
}

/// Compose the SELECT statement. `projections` is a list of SQL fragments
/// already rendered (the service owns projection semantics); `joins` a list
/// of (join_table_ref, alias, on_sql) triples; `sorting` a list of (sql, dir).
#[allow(clippy::too_many_arguments)]
pub fn build_select(
    base_ref: &str,
    projections: &[String],
    joins: &[(String, String, String)],
    filters: &[FilterExpr],
    deleted_mode: &str,
    has_deleted_at: bool,
    sorting: &[(String, String)],
    limit: Option<i64>,
    offset: i64,
    include_total_records_window: bool,
    pg_type_of: &(dyn Fn(&str) -> Option<String> + Send + Sync),
) -> Result<ComposedSelect, String> {
    let mut w = ParamWriter::new();
    let mut proj: Vec<String> = projections.to_vec();
    if include_total_records_window {
        proj.push(format!(
            "COUNT(*) OVER() AS {}",
            quote_ident("_total_records")
        ));
    }
    let mut sql_parts = vec![format!("SELECT {}", proj.join(", "))];
    sql_parts.push(format!("FROM {base_ref}"));
    for (join_table, alias, on_sql) in joins {
        let alias_clause = if alias.is_empty() {
            String::new()
        } else {
            format!(" AS {}", quote_ident(alias))
        };
        sql_parts.push(format!("LEFT JOIN {join_table}{alias_clause} ON {on_sql}"));
    }
    let where_parts = render_where(
        filters,
        deleted_mode,
        has_deleted_at,
        &mut w,
        pg_type_of,
        base_ref,
    )?;
    if !where_parts.is_empty() {
        let multi = where_parts.len() > 1;
        let clauses: Vec<String> = where_parts
            .iter()
            .map(|c| if multi { format!("({c})") } else { c.clone() })
            .collect();
        sql_parts.push(format!("WHERE {}", clauses.join(" AND ")));
    }
    if !sorting.is_empty() {
        sql_parts.push(format!(
            "ORDER BY {}",
            sorting
                .iter()
                .map(|(s, d)| format!("{s} {d}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(l) = limit {
        sql_parts.push(format!("LIMIT {l}"));
    }
    if offset != 0 {
        sql_parts.push(format!("OFFSET {offset}"));
    }
    Ok((sql_parts.join(" "), w.params))
}
