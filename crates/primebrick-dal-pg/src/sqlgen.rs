//! sqlgen — SQL generators for the repository write/read operations.
//!
//! Pure builders: every operation returns an ordered list of steps
//! `[(sql, params), ...]` — the exact text the client would send, byte-exact
//! against the fabric-spec sql-generation golden vectors. No execution, no
//! I/O — the generation never branches on responses (the python port proves
//! byte-exactness with pure builders), so the recording seam collapses into
//! the transcript itself.
//!
//! Transcribed from the byte-proven python port
//! (primebrick-v3-dal-py/src/primebrick_dal/sqlgen.py), itself frozen against
//! the TS reference Repository. Construction rules (never guessed):
//!
//! - params are allocated LOGICALLY per operation (write positions first,
//!   then identity, then version) — their `$N` numbering follows the write
//!   positions, never the textual order of appearance across the CTE chain;
//! - integer-typed temp-table slots coerce bigint inputs to number semantics
//!   (`Value::Number` — the honest analog of the TS `number` descriptor);
//! - audit stamps use `clock_timestamp()` inline, never a param;
//! - single-row add does NOT write `version` (server default); bulk add
//!   writes version=1 explicitly as a number param.
//!
//! The generation is metadata-driven: builders consume the `EntityMeta`
//! produced by the `#[entity]` authoring macro — the first slice where the
//! macro meets its natural consumer.

use std::sync::atomic::{AtomicU64, Ordering};

use primebrick_core::Value;

use crate::meta::{ColumnMeta, EntityMeta};

const FIXED_TIMEOUT_MS: u64 = 1_800_000;

/// One ordered transcript step — the exact statement text plus its
/// positional params in allocation order.
#[derive(Debug, Clone)]
pub struct Step {
    pub sql: String,
    pub params: Vec<Value>,
}

fn returning(entity: &EntityMeta) -> String {
    entity
        .columns
        .iter()
        .map(|c| format!("\"{0}\" AS \"{0}\"", c.name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn select_list(entity: &EntityMeta) -> String {
    let q = qualified(entity);
    entity
        .columns
        .iter()
        .map(|c| format!("{q}.\"{0}\" AS \"{0}\"", c.name))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `"schema"."table"` — the qualified quoted reference.
fn qualified(entity: &EntityMeta) -> String {
    format!("\"{}\".\"{}\"", entity.schema, entity.table)
}

/// `schema.table` — the plain dotted form inside error jsonb payloads.
fn dotted(entity: &EntityMeta) -> String {
    format!("{}.{}", entity.schema, entity.table)
}

/// Domain columns — the writeable business inventory: never audit stamps,
/// never deletion markers, never the key (server-generated identity).
/// Declaration order is the canonical meta order.
fn domain_columns(entity: &EntityMeta) -> Vec<&ColumnMeta> {
    entity
        .columns
        .iter()
        .filter(|c| c.audit.is_none() && c.deletable.is_none() && !c.key)
        .collect()
}

/// Uniqueness within the session, zero dependencies: nanosecond clock XOR
/// a process-wide atomic counter, rendered as exactly 16 lowercase hex
/// chars. The runner masks the suffix positionally — the shape is the
/// contract, never the value.
fn hex16() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos() as u64 ^ d.as_secs());
    let n = nanos
        ^ COUNTER
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("{n:016x}")
}

/// Integer-typed temp-table slots coerce to number semantics — bigint
/// inputs become `Value::Number` (the TS `number` analog); the lossy edge
/// is contractual, never hidden.
fn number_coerced(v: &Value) -> Value {
    match v {
        Value::BigInt(b) => Value::Number(b.to_string().parse::<f64>().unwrap_or(f64::NAN)),
        Value::Number(n) => Value::Number(*n),
        other => other.clone(),
    }
}

fn obj_get(obj: &Value, key: &str) -> Value {
    obj.as_object()
        .and_then(|o| o.get(key))
        .cloned()
        .unwrap_or(Value::Null)
}

// ───────────────────────────── single-row add ─────────────────────────────

pub fn build_add(entity: &EntityMeta, values: &Value, actor: &str) -> Vec<Step> {
    let cols: Vec<&ColumnMeta> = domain_columns(entity)
        .into_iter()
        .filter(|c| values.as_object().is_some_and(|o| o.get(c.name).is_some()))
        .collect();
    let col_list = cols
        .iter()
        .map(|c| format!("\"{}\"", c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let audit_tail = "\"created_at\", \"created_by\", \"updated_at\", \"updated_by\"";
    let insert_cols = if cols.is_empty() {
        audit_tail.to_string()
    } else {
        format!("{col_list}, {audit_tail}")
    };

    // param allocation: domain values in declaration order ($1..$n),
    // then created_by $(n+1), updated_by $(n+2)
    let mut params: Vec<Value> = cols.iter().map(|c| obj_get(values, c.name)).collect();
    let created_by_ix = params.len() + 1;
    params.push(Value::string(actor));
    let updated_by_ix = params.len() + 1;
    params.push(Value::string(actor));

    let n = cols.len();
    let placeholders = (1..=n)
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let values_sql = format!(
        "({placeholders}, clock_timestamp(), ${created_by_ix}, clock_timestamp(), ${updated_by_ix})"
    );

    // conflict detection: one IS NOT DISTINCT FROM per unique column
    let unique_cols: Vec<&&ColumnMeta> = cols.iter().filter(|c| c.unique).collect();
    let mut cases: Vec<String> = Vec::new();
    let mut wheres: Vec<String> = Vec::new();
    for c in &unique_cols {
        let ix = cols.iter().position(|x| x.name == c.name).unwrap() + 1;
        let pred = format!(
            "(t.\"{}\" IS NOT DISTINCT FROM ${ix} AND ${ix} IS NOT NULL)",
            c.name
        );
        cases.push(format!(
            "         CASE WHEN {pred} THEN '{}' END AS c_constraint,\n         CASE WHEN {pred} THEN jsonb_build_object('{}', ${ix}) END AS c_keys",
            c.name, c.name
        ));
        wheres.push(pred);
    }
    let where_sql = if wheres.len() == 1 {
        format!("  WHERE {}", wheres[0])
    } else {
        format!("  WHERE {}", wheres.join("\n    OR "))
    };

    let sql = format!(
        "WITH ins AS (\n  INSERT INTO {} ({insert_cols}) VALUES {values_sql}\n  ON CONFLICT DO NOTHING\n  RETURNING {}\n),\nconflict AS (\n  SELECT t.\"uuid\" AS c_uuid, t.\"deleted_at\" AS c_deleted_at,\n{}\n  FROM {} t\n{where_sql}\n  LIMIT 1\n),\nraised AS (\n  SELECT public.pg_raise(\n    CASE WHEN c.c_deleted_at IS NULL THEN 'ERR04' ELSE 'ERR05' END,\n    'add: unique constraint violation on {}',\n    jsonb_build_object(\n      'entity', '{}',\n      'table', '{}',\n      'uuid', c.c_uuid::text,\n      'constraint', c.c_constraint,\n      'keys', c.c_keys\n    )::text\n  ) AS _raised\n  FROM conflict c\n)\nSELECT ins.* FROM ins WHERE NOT EXISTS (SELECT 1 FROM raised)",
        qualified(entity),
        returning(entity),
        cases.join(",\n"),
        qualified(entity),
        entity.entity_class,
        entity.entity_class,
        dotted(entity),
    );
    vec![Step { sql, params }]
}

// ───────────────────────────── single-row update ──────────────────────────

pub fn build_update(entity: &EntityMeta, payload: &Value, actor: &str) -> Vec<Step> {
    let key = entity
        .columns
        .iter()
        .find(|c| c.key)
        .map_or("uuid", |c| c.name);
    let uuid_v = obj_get(payload, key);
    let version_v = obj_get(payload, "version");

    let changed: Vec<&ColumnMeta> = domain_columns(entity)
        .into_iter()
        .filter(|c| payload.as_object().is_some_and(|o| o.get(c.name).is_some()))
        .collect();

    // allocation: $1 updated_by actor, $2.. changed domain values,
    // then key, then version
    let mut params: Vec<Value> = vec![Value::string(actor)];
    let mut slots: Vec<(&str, usize)> = Vec::new();
    for c in &changed {
        slots.push((c.name, params.len() + 1));
        params.push(obj_get(payload, c.name));
    }
    let key_ix = params.len() + 1;
    params.push(uuid_v);
    let ver_ix = params.len() + 1;
    params.push(version_v);

    let mut set_parts = vec![
        "\"updated_at\" = clock_timestamp()".to_string(),
        "\"updated_by\" = $1".to_string(),
        "\"version\" = \"version\" + 1".to_string(),
    ];
    for (name, ix) in &slots {
        set_parts.push(format!("\"{name}\" = ${ix}"));
    }
    let set_sql = set_parts.join(", ");

    let unique_changed: Vec<&&ColumnMeta> = changed.iter().filter(|c| c.unique).collect();
    let mut conflict_cte = String::new();
    let mut not_exists = String::new();
    if !unique_changed.is_empty() {
        let mut cases: Vec<String> = Vec::new();
        let mut preds: Vec<String> = Vec::new();
        for c in &unique_changed {
            let ix = slots
                .iter()
                .find(|(n, _)| n == &c.name)
                .map(|(_, i)| *i)
                .unwrap();
            let pred = format!(
                "(t.\"{}\" IS NOT DISTINCT FROM ${ix} AND ${ix} IS NOT NULL)",
                c.name
            );
            cases.push(format!(
                "         CASE WHEN {pred} THEN '{}' END AS c_constraint,\n         CASE WHEN {pred} THEN jsonb_build_object('{}', ${ix}) END AS c_keys",
                c.name, c.name
            ));
            preds.push(pred);
        }
        let or_sql = if preds.len() == 1 {
            preds.join(" AND ")
        } else {
            preds.join(" OR ")
        };
        conflict_cte = format!(
            "conflict AS (\n  SELECT t.\"uuid\" AS c_uuid, t.\"deleted_at\" AS c_deleted_at,\n{}\n  FROM t0, {} t\n  WHERE t.\"uuid\" IS DISTINCT FROM ${key_ix}\n    AND ({or_sql})\n  LIMIT 1\n),\nraised AS (\n  SELECT public.pg_raise(\n    CASE WHEN c.c_deleted_at IS NULL THEN 'ERR04' ELSE 'ERR05' END,\n    'update: unique constraint violation on {}',\n    jsonb_build_object(\n      'entity', '{}',\n      'table', '{}',\n      'uuid', c.c_uuid::text,\n      'constraint', c.c_constraint,\n      'keys', c.c_keys\n    )::text\n  ) AS _raised\n  FROM conflict c\n),\n",
            cases.join(",\n"),
            qualified(entity),
            entity.entity_class,
            entity.entity_class,
            dotted(entity),
        );
        not_exists = "\n    AND NOT EXISTS (SELECT 1 FROM raised)".to_string();
    }

    let sql = format!(
        "WITH matched AS (\n  SELECT * FROM {} WHERE \"uuid\" = ${key_ix}\n),\nguard AS (\n  SELECT public.pg_raise(\n    'ERR10',\n    'update: identity match resolved to multiple rows',\n    jsonb_build_object(\n      'table', '{}',\n      'match', jsonb_build_object('uuid', ${key_ix})\n    )::text\n  ) AS _raised\n  WHERE (SELECT count(*) FROM matched) > 1\n),\nt0 AS (\n  SELECT * FROM matched WHERE 1=1 AND \"version\" = ${ver_ix}\n),\n{conflict_cte}upd AS (\n  UPDATE {} SET {set_sql} WHERE \"uuid\" = ${key_ix} AND \"version\" = ${ver_ix}{not_exists}\n  RETURNING {}\n)\nSELECT * FROM upd",
        qualified(entity),
        qualified(entity),
        qualified(entity),
        returning(entity),
    );
    vec![Step { sql, params }]
}

// ───────────────────────────── single-row delete ──────────────────────────

pub fn build_delete(entity: &EntityMeta, match_obj: &Value, actor: &str) -> Vec<Step> {
    let key = entity
        .columns
        .iter()
        .find(|c| c.key)
        .map_or("uuid", |c| c.name);
    // allocation: $1 deleted_by actor, $2 updated_by actor, $3 key, $4 version
    let params = vec![
        Value::string(actor),
        Value::string(actor),
        obj_get(match_obj, key),
        obj_get(match_obj, "version"),
    ];
    let key_ix = 3;
    let ver_ix = 4;

    let sql = format!(
        "WITH matched AS (\n  SELECT * FROM {} WHERE \"uuid\" = ${key_ix}\n),\nguard AS (\n  SELECT public.pg_raise(\n    'ERR10',\n    'delete: identity match resolved to multiple rows',\n    jsonb_build_object(\n      'table', '{}',\n      'match', jsonb_build_object('uuid', ${key_ix})\n    )::text\n  ) AS _raised\n  WHERE (SELECT count(*) FROM matched) > 1\n),\nw AS (\n  UPDATE {} SET \"deleted_at\" = clock_timestamp(), \"deleted_by\" = $1, \"updated_at\" = clock_timestamp(), \"updated_by\" = $2, \"version\" = \"version\" + 1 WHERE \"uuid\" = ${key_ix} AND \"version\" = ${ver_ix}\n    AND NOT EXISTS (SELECT 1 FROM guard)\n  RETURNING {}\n)\nSELECT * FROM w",
        qualified(entity),
        qualified(entity),
        qualified(entity),
        returning(entity),
    );
    vec![Step { sql, params }]
}

// ───────────────────────────── reads ──────────────────────────────────────

pub fn build_find_by_uuid(entity: &EntityMeta, uuid: &Value) -> Vec<Step> {
    let sql = format!(
        "SELECT {} FROM {} WHERE {}.\"deleted_at\" IS NULL AND {}.\"uuid\" = $1",
        select_list(entity),
        qualified(entity),
        qualified(entity),
        qualified(entity),
    );
    vec![Step {
        sql,
        params: vec![uuid.clone()],
    }]
}

pub fn build_find_all(entity: &EntityMeta, include_deleted: bool) -> Vec<Step> {
    let where_sql = if include_deleted {
        String::new()
    } else {
        format!(" WHERE {}.\"deleted_at\" IS NULL", qualified(entity))
    };
    let sql = format!(
        "SELECT {} FROM {}{where_sql}",
        select_list(entity),
        qualified(entity),
    );
    vec![Step {
        sql,
        params: Vec::new(),
    }]
}

// ───────────────────────────── bulk: shared pieces ────────────────────────

fn bulk_prefix() -> Vec<Step> {
    vec![
        Step {
            sql: "BEGIN".to_string(),
            params: Vec::new(),
        },
        Step {
            sql: format!("SET LOCAL statement_timeout TO {FIXED_TIMEOUT_MS}"),
            params: Vec::new(),
        },
    ]
}

fn dup_check(op_name: &str, entity: &EntityMeta, tmp: &str) -> String {
    format!(
        "WITH dup AS (\n  SELECT tmp.row_ix, count(*) AS hits\n  FROM \"{tmp}\" tmp\n  JOIN {} t ON t.\"uuid\" = tmp.\"uuid\"\n  GROUP BY tmp.row_ix\n  HAVING count(*) > 1\n),\ndet AS (\n  SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) AS rows\n  FROM (SELECT row_ix, hits FROM dup ORDER BY row_ix LIMIT 10) x\n)\nSELECT public.pg_raise(\n  'ERR10',\n  '{op_name}: ambiguous identity — item(s) matched multiple rows on {}',\n  jsonb_build_object(\n    'entity', '{}',\n    'table', '{}',\n    'rows', det.rows\n  )::text\n)\nFROM det\nWHERE EXISTS (SELECT 1 FROM dup)",
        qualified(entity),
        entity.entity_class,
        entity.entity_class,
        dotted(entity),
    )
}

fn stale_check(op_name: &str, entity: &EntityMeta, tmp: &str) -> String {
    format!(
        "WITH st AS (\n  SELECT tmp.row_ix AS s_ix, jsonb_build_object('uuid', tmp.\"uuid\") AS s_match,\n         t.\"uuid\" AS s_pk,\n         t.\"version\" AS s_actual, tmp.expected_version AS s_expected,\n         (t.\"uuid\" IS NULL) AS s_vanished\n  FROM \"{tmp}\" tmp\n  LEFT JOIN {} t ON t.\"uuid\" = tmp.\"uuid\"\n  WHERE t.\"uuid\" IS NULL OR t.\"version\" IS DISTINCT FROM tmp.expected_version\n),\nagg AS (SELECT count(*) AS n, CASE WHEN bool_and(s_vanished) THEN 'ERR03' ELSE 'ERR01' END AS code FROM st),\ndet AS (\n  SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) AS rows\n  FROM (\n    SELECT s_ix AS row_ix, s_pk AS pk, s_match AS match,\n           s_expected AS expected_version, s_actual AS actual_version,\n           s_vanished AS vanished,\n           CASE WHEN s_vanished THEN 'ERR03' ELSE 'ERR01' END AS code\n    FROM st ORDER BY s_ix LIMIT 10\n  ) x\n)\nSELECT public.pg_raise(\n  agg.code,\n  '{op_name}: stale or missing rows on {}',\n  jsonb_build_object(\n    'entity', '{}',\n    'table', '{}',\n    'stale', agg.n,\n    'rows', det.rows\n  )::text\n)\nFROM agg, det\nWHERE agg.n > 0",
        qualified(entity),
        entity.entity_class,
        entity.entity_class,
        dotted(entity),
    )
}

// ───────────────────────────── bulk add ───────────────────────────────────

pub fn build_add_many(entity: &EntityMeta, rows: &[Value], actor: &str) -> Vec<Step> {
    let tmp = format!("tmp_add_{}_", entity.table) + &hex16();
    let mut steps = bulk_prefix();

    let dom_cols = domain_columns(entity);
    let dom_list = dom_cols
        .iter()
        .map(|c| format!("\"{}\"", c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let tmp_cols = format!(
        "{dom_list}, \"created_at\", \"created_by\", \"updated_at\", \"updated_by\", \"version\""
    );

    steps.push(Step {
        sql: format!(
            "CREATE TEMP TABLE \"{tmp}\" ON COMMIT DROP AS SELECT {tmp_cols} FROM {} WHERE false",
            qualified(entity)
        ),
        params: Vec::new(),
    });

    // insert rows: per row — domain values, created_by actor, updated_by
    // actor, version number-coerced 1
    let mut params: Vec<Value> = Vec::new();
    let mut tuples: Vec<String> = Vec::new();
    for row in rows {
        let mut slots: Vec<String> = Vec::new();
        for c in &dom_cols {
            slots.push(format!("${}", params.len() + 1));
            params.push(obj_get(row, c.name));
        }
        let created_ix = params.len() + 1;
        params.push(Value::string(actor));
        let updated_ix = params.len() + 1;
        params.push(Value::string(actor));
        let ver_ix = params.len() + 1;
        params.push(Value::Number(1.0));
        tuples.push(format!(
            "({}, clock_timestamp(), ${created_ix}, clock_timestamp(), ${updated_ix}, ${ver_ix})",
            slots.join(", ")
        ));
    }
    steps.push(Step {
        sql: format!(
            "INSERT INTO \"{tmp}\" ({tmp_cols}) VALUES {}",
            tuples.join(", ")
        ),
        params,
    });

    // conflict check against live table
    let mut cases: Vec<String> = Vec::new();
    let mut joins: Vec<String> = Vec::new();
    for c in &dom_cols {
        if c.unique {
            let pred = format!(
                "(t.\"{0}\" IS NOT DISTINCT FROM tmp.\"{0}\" AND tmp.\"{0}\" IS NOT NULL)",
                c.name
            );
            cases.push(format!(
                "         CASE WHEN {pred} THEN '{}' END AS c_constraint,\n         CASE WHEN {pred} THEN jsonb_build_object('{}', tmp.\"{}\") END AS c_keys",
                c.name, c.name, c.name
            ));
            joins.push(pred);
        }
    }
    let join_sql = if joins.len() == 1 {
        joins.join(" AND ")
    } else {
        joins.join(" OR ")
    };
    steps.push(Step {
        sql: format!(
            "WITH conf AS (\n  SELECT t.\"uuid\" AS c_uuid, NULL AS c_input_uuid,\n         t.\"deleted_at\" AS c_deleted_at,\n{}\n  FROM \"{tmp}\" tmp\n  JOIN {} t ON {join_sql}\n),\nagg AS (SELECT count(*) AS n, bool_and(c_deleted_at IS NOT NULL) AS all_del FROM conf),\ndet AS (\n  SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) AS rows\n  FROM (\n    SELECT c_uuid AS uuid, c_input_uuid AS input_uuid,\n           CASE WHEN c_deleted_at IS NULL THEN 'ERR04' ELSE 'ERR05' END AS code,\n           (c_deleted_at IS NOT NULL) AS deleted, c_constraint AS \"constraint\",\n           c_keys AS keys\n    FROM conf LIMIT 10\n  ) x\n)\nSELECT public.pg_raise(\n  CASE WHEN agg.all_del THEN 'ERR05' ELSE 'ERR04' END,\n  'addMany: unique constraint violation on {}',\n  jsonb_build_object(\n    'entity', '{}',\n    'table', '{}',\n    'conflicts', agg.n,\n    'rows', det.rows\n  )::text\n)\nFROM agg, det\nWHERE agg.n > 0",
            cases.join(",\n"),
            qualified(entity),
            entity.entity_class,
            entity.entity_class,
            dotted(entity),
        ),
        params: Vec::new(),
    });

    steps.push(Step {
        sql: format!(
            "INSERT INTO {} ({tmp_cols}) SELECT {tmp_cols} FROM \"{tmp}\"",
            qualified(entity)
        ),
        params: Vec::new(),
    });
    steps.push(Step {
        sql: "COMMIT".to_string(),
        params: Vec::new(),
    });
    steps
}

// ───────────────────────────── bulk update ────────────────────────────────

pub fn build_update_many(entity: &EntityMeta, rows: &[Value], actor: &str) -> Vec<Step> {
    let tmp = format!("tmp_update_{}_", entity.table) + &hex16();
    let mut steps = bulk_prefix();

    // updatable domain columns present in ANY row — golden: name only
    let present: Vec<&ColumnMeta> = domain_columns(entity)
        .into_iter()
        .filter(|c| {
            rows.iter()
                .any(|r| r.as_object().is_some_and(|o| o.get(c.name).is_some()))
        })
        .collect();
    let cols_list = present
        .iter()
        .map(|c| format!("\"{}\"", c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let tmp_cols = format!(
        "NULL::bigint AS row_ix, \"uuid\", {cols_list}, \"updated_at\", \"updated_by\", NULL::integer AS expected_version"
    );
    steps.push(Step {
        sql: format!(
            "CREATE TEMP TABLE \"{tmp}\" ON COMMIT DROP AS SELECT {tmp_cols} FROM {} WHERE false",
            qualified(entity)
        ),
        params: Vec::new(),
    });

    let insert_cols = format!(
        "(row_ix, \"uuid\", {cols_list}, \"updated_at\", \"updated_by\", \"expected_version\")"
    );
    let mut params: Vec<Value> = Vec::new();
    let mut tuples: Vec<String> = Vec::new();
    for (ix, row) in rows.iter().enumerate() {
        let mut slots: Vec<String> = Vec::new();
        slots.push(format!("${}", params.len() + 1));
        params.push(Value::Number(ix as f64)); // row_ix — loop counter, number semantics
        slots.push(format!("${}", params.len() + 1));
        params.push(obj_get(row, "uuid"));
        for c in &present {
            slots.push(format!("${}", params.len() + 1));
            params.push(obj_get(row, c.name));
        }
        let actor_ix = params.len() + 1;
        params.push(Value::string(actor));
        let ver_ix = params.len() + 1;
        params.push(number_coerced(&obj_get(row, "version"))); // integer-typed slot — number coercion
        // tuple layout: row_ix, uuid, <domain...>, clock, actor, expected_version
        let head = slots[..2 + present.len()].join(", ");
        tuples.push(format!(
            "({head}, clock_timestamp(), ${actor_ix}, ${ver_ix})"
        ));
    }
    steps.push(Step {
        sql: format!(
            "INSERT INTO \"{tmp}\" {insert_cols} VALUES {}",
            tuples.join(", ")
        ),
        params,
    });

    steps.push(Step {
        sql: dup_check("updateMany", entity, &tmp),
        params: Vec::new(),
    });
    steps.push(Step {
        sql: stale_check("updateMany", entity, &tmp),
        params: Vec::new(),
    });

    let mut set_parts: Vec<String> = present
        .iter()
        .map(|c| format!("\"{0}\" = tmp.\"{0}\"", c.name))
        .collect();
    set_parts.push("\"updated_at\" = tmp.\"updated_at\"".to_string());
    set_parts.push("\"updated_by\" = tmp.\"updated_by\"".to_string());
    set_parts.push(format!(
        "\"version\" = {}.\"version\" + 1",
        qualified(entity)
    ));
    steps.push(Step {
        sql: format!(
            "UPDATE {} SET {} FROM \"{tmp}\" tmp WHERE {}.\"uuid\" = tmp.\"uuid\" AND {}.\"version\" = tmp.expected_version",
            qualified(entity),
            set_parts.join(", "),
            qualified(entity),
            qualified(entity),
        ),
        params: Vec::new(),
    });
    steps.push(Step {
        sql: "COMMIT".to_string(),
        params: Vec::new(),
    });
    steps
}

// ───────────────────────────── bulk delete ────────────────────────────────

pub fn build_delete_many(entity: &EntityMeta, rows: &[Value], actor: &str) -> Vec<Step> {
    let tmp = format!("tmp_delete_{}_", entity.table) + &hex16();
    let mut steps = bulk_prefix();

    steps.push(Step {
        sql: format!(
            "CREATE TEMP TABLE \"{tmp}\" ON COMMIT DROP AS SELECT NULL::bigint AS row_ix, \"uuid\", NULL::integer AS expected_version FROM {} WHERE false",
            qualified(entity)
        ),
        params: Vec::new(),
    });

    let mut params: Vec<Value> = Vec::new();
    let mut tuples: Vec<String> = Vec::new();
    for (ix, row) in rows.iter().enumerate() {
        let r = params.len() + 1;
        params.push(Value::Number(ix as f64));
        let u = params.len() + 1;
        params.push(obj_get(row, "uuid"));
        let v = params.len() + 1;
        params.push(number_coerced(&obj_get(row, "version")));
        tuples.push(format!("(${r}, ${u}, ${v})"));
    }
    steps.push(Step {
        sql: format!(
            "INSERT INTO \"{tmp}\" (row_ix, \"uuid\", expected_version) VALUES {}",
            tuples.join(", ")
        ),
        params,
    });

    steps.push(Step {
        sql: dup_check("deleteMany", entity, &tmp),
        params: Vec::new(),
    });
    steps.push(Step {
        sql: stale_check("deleteMany", entity, &tmp),
        params: Vec::new(),
    });

    steps.push(Step {
        sql: format!(
            "UPDATE {} SET \"deleted_at\" = clock_timestamp(), \"deleted_by\" = $1, \"updated_at\" = clock_timestamp(), \"updated_by\" = $2, \"version\" = {}.\"version\" + 1 FROM \"{tmp}\" tmp WHERE {}.\"uuid\" = tmp.\"uuid\" AND {}.\"version\" = tmp.expected_version",
            qualified(entity),
            qualified(entity),
            qualified(entity),
            qualified(entity),
        ),
        params: vec![Value::string(actor), Value::string(actor)],
    });
    steps.push(Step {
        sql: "COMMIT".to_string(),
        params: Vec::new(),
    });
    steps
}

// ───────────────────────────── dispatcher ─────────────────────────────────

/// The operation vocabulary of the surface — mirrors the python dispatcher
/// operation-for-operation. `args` is the tagged-materialized input object;
/// `actor` is the write-path attribution string.
pub fn generate(
    entity: &EntityMeta,
    operation: &str,
    args: &Value,
    actor: &str,
) -> Result<Vec<Step>, String> {
    match operation {
        "add" => Ok(build_add(entity, &obj_get(args, "values"), actor)),
        "update" => Ok(build_update(entity, &obj_get(args, "payload"), actor)),
        "delete" => Ok(build_delete(entity, &obj_get(args, "match"), actor)),
        "findByUUID" => Ok(build_find_by_uuid(entity, &obj_get(args, "uuid"))),
        "findAll" => {
            let include = obj_get(args, "filter")
                .as_object()
                .and_then(|f| f.get("includeDeleted"))
                .is_some_and(|v| matches!(v, Value::Bool(true)));
            Ok(build_find_all(entity, include))
        }
        "addMany" | "updateMany" | "deleteMany" => {
            let rows = match obj_get(args, "rows") {
                Value::Array(items) => items,
                _ => return Err(format!("{operation} requires rows array")),
            };
            match operation {
                "addMany" => Ok(build_add_many(entity, &rows, actor)),
                "updateMany" => Ok(build_update_many(entity, &rows, actor)),
                _ => Ok(build_delete_many(entity, &rows, actor)),
            }
        }
        other => Err(format!("unknown operation {other}")),
    }
}
