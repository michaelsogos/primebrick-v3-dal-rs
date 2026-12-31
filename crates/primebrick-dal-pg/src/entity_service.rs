//! entity_service.rs — the rust port of the dal-pg entity-service composition
//! layer (RS-W25), measured byte-exact by the entity-list-composition surface.
//!
//! Scope discipline mirrors the python port exactly: the golden exercises the
//! canonical entity family only — pagination coercion, sort resolution +
//! fail-closed rejection, search scoping + needle construction, filter
//! translation, deleted_records coercion, the out-of-range probe and response
//! shaping on live PG. No FLE/secured plane (the fixture carries none —
//! zero-cost absence), no write ops here (the executor owns them, already
//! green on its own surfaces).
//!
//! Reference mirrored: primebrick-v3-dal-py entity_service.py list path,
//! itself the byte-faithful port of primebrick-dal-v3 entity-service.ts.

use std::collections::HashSet;

use primebrick_core::{OrderedObject, Value};

use crate::meta::EntityMeta;
use crate::query_plane::{
    FilterExpr, ParamWriter, TEXTLIKE_PG_TYPES, build_select, fv, group, normalize_pg_type,
    quote_ident, raw, render_where,
};

pub const PAGE_SIZE_MAX: i64 = 250;

/// operator vocabulary — query/list-filters.ts DEFAULT_VALID_OPS, closed.
pub const DEFAULT_VALID_OPS: [&str; 16] = [
    "=",
    "!=",
    "<>",
    "<",
    "<=",
    ">",
    ">=",
    "ILIKE",
    "LIKE",
    "IN",
    "NOT IN",
    "BETWEEN",
    "IS",
    "IS NOT",
    "IS NULL",
    "IS NOT NULL",
];

const INT_PG: [&str; 9] = [
    "int2",
    "int4",
    "int8",
    "smallint",
    "integer",
    "bigint",
    "serial",
    "bigserial",
    "oid",
];
const NUMERIC_PG: [&str; 7] = [
    "numeric",
    "decimal",
    "real",
    "double precision",
    "float4",
    "float8",
    "money",
];
const TEMPORAL_PG: [&str; 5] = ["timestamptz", "timestamp", "date", "time", "timetz"];
const VALUE_UNCHECKED_OPS: [&str; 6] = ["LIKE", "ILIKE", "IS", "IS NOT", "IS NULL", "IS NOT NULL"];

// ─── typed error vocabulary — js_name + stable code are the wire contract ───

#[derive(Debug)]
pub struct ServiceError {
    pub js_name: &'static str,
    pub code: &'static str,
    pub message: String,
    /// The PG wire DETAIL payload carried lossless from the DalError — the
    /// brick bridge passes it to the server boundary, whose mapper parses it
    /// once. Middle layers never inspect the payload.
    pub detail: Option<String>,
}

impl ServiceError {
    pub fn validation(message: String) -> Self {
        ServiceError {
            detail: None,
            js_name: "ValidationError",
            code: "VALIDATION",
            message,
        }
    }
    pub fn page_size_exceeded(message: String) -> Self {
        ServiceError {
            detail: None,
            js_name: "PageSizeExceededError",
            code: "ERR13",
            message,
        }
    }
    pub fn page_out_of_range(message: String) -> Self {
        ServiceError {
            detail: None,
            js_name: "PageOutOfRangeError",
            code: "PAGE_OUT_OF_RANGE",
            message,
        }
    }
    pub fn not_found(message: String) -> Self {
        ServiceError {
            detail: None,
            js_name: "NotFoundError",
            code: "NOT_FOUND",
            message,
        }
    }
    pub fn internal(message: String) -> Self {
        ServiceError {
            detail: None,
            js_name: "Error",
            code: "INTERNAL",
            message,
        }
    }
    /// Query-oracle enforcement (mirror of query-builder.ts piece 5/8): a
    /// filter/sort reaching the SQL plane on a secured column can never work
    /// (random-iv ciphertext) and MUST fail fast typed — never the raw
    /// missing-column SQL error, never a silent wrong answer.
    pub fn fle_secured_query(where_: &str, sql_name: &str) -> Self {
        ServiceError {
            detail: None,
            js_name: "FleSecuredQueryError",
            code: "FLE_SECURED_QUERY",
            message: format!(
                "{where_} references secured column '{sql_name}' — secured columns are never SQL-queryable (the RAM query index is the only query plane); refusing the query instead of silently lying"
            ),
        }
    }
}

pub type ServiceResult<T> = Result<T, ServiceError>;

/// extJsonStringify for the small literal shapes error messages embed —
/// arrays of strings render `["a", "b"]` exactly like the reference.
pub fn ext_json_small(value: &Value) -> String {
    primebrick_core::ext_json_stringify(value, None)
}

/// SQL-plane substring wrapping parity: LIKE/ILIKE string values without
/// `%` are wrapped as `%value%` by the SQL filter translation — the index
/// evaluation applies the identical wrapping so the two planes answer
/// the same question.
fn wrap_substring_like(op: &str, value: &Value) -> Value {
    let upper = op.to_uppercase();
    if (upper == "ILIKE" || upper == "LIKE")
        && let Some(s) = value.as_str()
        && !s.contains('%')
    {
        return Value::string(format!("%{s}%"));
    }
    value.clone()
}

/// JS-Set-ordered combination — insertion order preserved: AND intersects in
/// first-set order, OR unions in concatenation order, exactly like the reference.
fn combine_uuid_sets(sets: &[Vec<String>], connector: &str) -> Vec<String> {
    if sets.is_empty() {
        return Vec::new();
    }
    if connector.eq_ignore_ascii_case("OR") {
        let mut out: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for s in sets {
            for u in s {
                if seen.insert(u.clone()) {
                    out.push(u.clone());
                }
            }
        }
        return out;
    }
    let mut out: Vec<String> = sets[0].clone();
    for s in &sets[1..] {
        let members: HashSet<&String> = s.iter().collect();
        out.retain(|u| members.contains(u));
    }
    // AND dedupes preserving first-set order exactly like the python dict vessel.
    let mut seen = HashSet::new();
    out.retain(|u| seen.insert(u.clone()));
    out
}

/// entity-service.ts buildIlikeNeedle — byte-faithful port:
/// `%`→`#%`, `_`→`#_`, `#`→`##` (escape-char literals); `\*`/`\?` become the
/// SQL wildcards `%`/`_` (the escape hatch — measured: unescaped `*`/`?` are
/// LITERALS, search/wildcard-star rows=0); a lone `\` stays literal.
/// Returns (needle, true_chars, has_escaped_wildcard).
pub fn build_ilike_needle(raw_text: &str) -> (String, usize, bool) {
    let mut out = String::new();
    let mut true_chars = 0usize;
    let mut has_escaped = false;
    let chars: Vec<char> = raw_text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            let nxt = chars.get(i + 1);
            if nxt == Some(&'*') || nxt == Some(&'?') {
                out.push(if nxt == Some(&'*') { '%' } else { '_' });
                has_escaped = true;
                i += 2;
                continue;
            }
            out.push('\\');
            true_chars += 1;
            i += 1;
            continue;
        }
        match ch {
            '%' => out.push_str("#%"),
            '_' => out.push_str("#_"),
            '#' => out.push_str("##"),
            other => out.push(other),
        }
        true_chars += 1;
        i += 1;
    }
    (format!("%{out}%"), true_chars, has_escaped)
}

/// toDto per-value: Instant → ISO wire string; everything else passes.
pub fn to_dto_value(v: &Value) -> Value {
    match v {
        Value::Instant(t) => Value::string(primebrick_core::instant_iso_millis(t)),
        other => other.clone(),
    }
}

/// The fixed-format uuid wire check — 8-4-4-4-12 lowercase-or-uppercase hex
/// groups dash-joined. Handwritten: a regex crate admission is never worth
/// twelve characters of arithmetic.
pub fn is_uuid_wire(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let lens = [8usize, 4, 4, 4, 12];
    for (part, want) in parts.iter().zip(lens.iter()) {
        if part.len() != *want || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
    }
    true
}

fn actor_alias(col: &str) -> &'static str {
    match col {
        "created_by" => "creator",
        "updated_by" => "updater",
        "deleted_by" => "deleter",
        "cloned_by" => "cloner",
        other => panic!("actor alias missing for {other}"),
    }
}

const SVC_TABLE: &str = "\"public\".\"service_registry\"";

/// The two SQL fragments of the service resolution for one actor column —
/// the single construction point every consumer shares (display projection,
/// verdict projections, joined-name search), mirroring svcNameSql/svcMatchSql
/// in auditable-joins.ts. col_ref is the fully qualified base-column ref.
pub fn svc_resolution_sql(col_ref: &str) -> (String, String) {
    let name_sql = format!(
        "(SELECT sr.\"name\" FROM {SVC_TABLE} sr WHERE {col_ref} LIKE 'system:%' \
         AND sr.\"code\" = split_part({col_ref}, ':', 2) \
         ORDER BY (sr.\"status\" = 'online') DESC, sr.\"updated_at\" DESC LIMIT 1)"
    );
    let match_sql = format!(
        "{col_ref} LIKE 'system:%' AND EXISTS(SELECT 1 FROM {SVC_TABLE} sr \
         WHERE sr.\"code\" = split_part({col_ref}, ':', 2))"
    );
    (name_sql, match_sql)
}

// ─── the composition object ─────────────────────────────────────────────────

/// The composition object — the list surface alone, growing per wave exactly
/// like the reference. Construction derives the wire sets once: searchable
/// scope, filterable universe, sortable universe, actor columns — every
/// query-time decision reads them.
pub struct EntityService<'a> {
    pub client: &'a tokio_postgres::Client,
    pub entity: &'static EntityMeta,
    pub meta: Value,
    /// the actor is a per-call SUPPLIER — the faithful port of the reference
    /// contract (entity-service.ts:209 `actor?: () => string`, US passes the
    /// sdk requireActor): resolution happens at write time inside the requesting
    /// task, never baked at construction. The list surface never invokes it.
    actor_supplier: Box<dyn Fn() -> String + Send + Sync>,
    /// meta columns not opted out, restricted to physically ILIKE-safe
    /// (textlike) columns. uuid + every joined-name key are admitted on top
    /// of the SCOPE at filter time, never inside it.
    searchable_scope: HashSet<String>,
    /// meta filterable≠false ∩ physically resolvable; the uid + audit actor
    /// columns are ALWAYS wire-filterable on top.
    filterable: HashSet<String>,
    /// physical columns — the surrogate PK never enters the wire contract
    /// unless it IS the public uid (key + not unique + not named uuid →
    /// excluded).
    sortable: HashSet<String>,
    /// audit actor display columns — created/updated always; deleter only
    /// when the column exists.
    actor_columns: Vec<String>,
    /// FLE custody port — injected at construction when the entity declares
    /// secured columns; writes fail closed without it, reads throw on
    /// ciphertext — ciphertext never travels the wire unopened.
    // Arc-shared: the RAM query index registry is process-global and
    // outlives any service instance — custody ownership must be shareable.
    // Write-path entry points keep the borrowed shape (they never touch the
    // registry); only the query-plane service upgrades.
    fle_custody: Option<std::sync::Arc<dyn crate::field_write_path::FieldKeyCustody>>,
    /// NATS event port — the integrated domain-event emission of the reference
    /// write path (entity_service.py `_emit_write_event`): when wired, every write
    /// drafts and emits fire-and-forget. None = eventless write by construction,
    /// exactly like the reference without a port.
    event_port: Option<std::sync::Arc<dyn crate::entity_events::EntityEventPort + Send + Sync>>,
    /// RAM query index keys (piece 6 ratified, W-FLE.5) — hot secured columns
    /// carry query power: the ONLY query plane ciphertext has. The index
    /// itself is process-global (registry), lazy-warmed at first touch.
    hot_secured_keys: HashSet<String>,
}

/// Audit ACTOR columns (`*_by`) — the lazy-ref contract applies to these
/// alone (created/updated/deleted-by family).
fn is_audit_actor(c: &crate::meta::ColumnMeta) -> bool {
    matches!(c.audit, Some("created_by") | Some("updated_by"))
        || matches!(c.deletable, Some("deleted_by"))
}

/// The query-scalar display form the error texts embed — strings render
/// raw (the reference interpolates the js value verbatim), numbers their
/// shortest form. Absent renders the empty string — coercion errors always
/// carry a present value.
fn display_query_scalar(v: Option<&Value>) -> String {
    match v {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if n.fract() == 0.0 {
                format!("{}", *n as i64)
            } else {
                format!("{n}")
            }
        }
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::BigInt(b)) => b.to_string(),
        _ => String::new(),
    }
}

impl<'a> EntityService<'a> {
    pub fn new(
        client: &'a tokio_postgres::Client,
        entity: &'static EntityMeta,
        meta: Value,
        actor_supplier: impl Fn() -> String + Send + Sync + 'static,
        display: Option<&str>,
    ) -> ServiceResult<EntityService<'a>> {
        // ref-display registration (RS-W39 — mirror of entity-service.ts:793
        // registerEntityService at construction): every service self-registers
        // under its derived api name so domain @Ref joins resolve their
        // target's facts from the process-global map. Construction-time
        // validation mirrors the reference selfDisplaySql render: an unknown
        // ${key} is a typed ValidationError HERE, never a runtime 42703.
        if let Some(tpl) = display {
            crate::display_template::render_display_template(tpl, entity, "clone_src")
                .map_err(ServiceError::validation)?;
        }
        crate::entity_registry::register_entity_service(entity, display, None);
        let cols: std::collections::HashMap<&str, &crate::meta::ColumnMeta> =
            entity.columns.iter().map(|c| (c.name, c)).collect();
        let empty_vec: &[Value] = &[];
        let meta_cols: &[Value] = meta
            .as_object()
            .and_then(|m| m.get("columns"))
            .and_then(Value::as_array)
            .unwrap_or(empty_vec);
        let physical_textlike: HashSet<&str> = entity
            .columns
            .iter()
            .filter(|c| TEXTLIKE_PG_TYPES.contains(&normalize_pg_type(c.pg_type).as_str()))
            .map(|c| c.name)
            .collect();
        let mut searchable_scope = HashSet::new();
        for mc in meta_cols {
            let key = mc
                .as_object()
                .and_then(|o| o.get("key"))
                .and_then(Value::as_str);
            let searchable = mc
                .as_object()
                .and_then(|o| o.get("searchable"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if let (Some(k), true) = (key, searchable)
                && physical_textlike.contains(k)
            {
                searchable_scope.insert(k.to_string());
            }
        }
        let mut filterable = HashSet::new();
        for mc in meta_cols {
            let key = mc
                .as_object()
                .and_then(|o| o.get("key"))
                .and_then(Value::as_str);
            let filterable_flag = mc
                .as_object()
                .and_then(|o| o.get("filterable"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if let (Some(k), true) = (key, filterable_flag)
                && cols.contains_key(k)
            {
                filterable.insert(k.to_string());
            }
        }
        // uuid + audit actor columns are always wire-filterable on top.
        filterable.insert("uuid".to_string());
        for c in entity.columns {
            if c.unique || is_audit_actor(c) {
                filterable.insert(c.name.to_string());
            }
        }
        let mut sortable = HashSet::new();
        for c in entity.columns {
            if !(c.key && !c.unique && c.name != "uuid") {
                sortable.insert(c.name.to_string());
            }
        }
        let mut actor_columns = Vec::new();
        for c in entity.columns {
            if is_audit_actor(c) {
                actor_columns.push(c.name.to_string());
            }
        }
        let mut hot_secured_keys = HashSet::new();
        for c in entity.columns {
            if c.field_secured && c.secured_hot {
                hot_secured_keys.insert(c.name.to_string());
            }
        }
        Ok(EntityService {
            client,
            entity,
            meta,
            actor_supplier: Box::new(actor_supplier),
            searchable_scope,
            filterable,
            sortable,
            actor_columns,
            fle_custody: None,
            event_port: None,
            hot_secured_keys,
        })
    }

    /// Chainable custody injection — mirror of the reference kwarg default
    /// None: entities without secured columns never pay nor name it.
    pub fn with_fle_custody(
        mut self,
        custody: Option<std::sync::Arc<dyn crate::field_write_path::FieldKeyCustody>>,
    ) -> Self {
        self.fle_custody = custody;
        self
    }

    /// Chainable event-port injection — the wire to the fabric bus.
    pub fn with_event_port(
        mut self,
        port: Option<std::sync::Arc<dyn crate::entity_events::EntityEventPort + Send + Sync>>,
    ) -> Self {
        self.event_port = port;
        self
    }

    /// The integrated domain-event emission — mirror of entity_service.py
    /// `_emit_write_event`: emission is unconditional per the reference; without a port the
    /// write is eventless by construction. Fire-and-forget: an emission failure
    /// NEVER crosses into the write outcome — the reference awaits-and-swallows
    /// exactly the same way.
    async fn emit_write_event(
        &self,
        action: &'static str,
        uuid_value: &str,
        actor: &str,
        before: Option<OrderedObject>,
        after: Option<OrderedObject>,
    ) {
        // RS-P4 contract fix: the reference suppresses emission only for
        // entities that ARE audit tables (isAuditTrailEntity — the recursion
        // guard) or by explicit @Entity(events) opt-out — never for entities
        // HAVING a trail (deferred-transaction.ts:949 + entity-service.ts
        // doc :202-208). In rust the recursion is impossible by construction
        // (write_audit_row writes through the raw conn, never the service
        // layer). RS-H6 item 1 closes the opt-out half: the entity-level
        // `events` authoring flag gates exactly like the reference.
        if !crate::meta::events_enabled(&self.entity.events, action) {
            return;
        }
        let Some(port) = &self.event_port else { return };
        let norm = |row: &Option<OrderedObject>| -> Value {
            match row {
                Some(r) => {
                    let mut out = OrderedObject::new();
                    for (k, v) in r.iter() {
                        out.insert(k, crate::entity_events::wire_normalize(v));
                    }
                    crate::entity_events::object_value(out)
                }
                None => Value::Null,
            }
        };
        let empty = OrderedObject::new();
        let delta = if action == "create" {
            after
                .as_ref()
                .map(crate::entity_events::create_delta)
                .unwrap_or_default()
        } else {
            crate::entity_events::diff_delta(
                before.as_ref().unwrap_or(&empty),
                after.as_ref().unwrap_or(&empty),
            )
        };
        let version = after.as_ref().and_then(|r| r.get("version")).cloned();
        let entity_api = crate::entity_registry::entity_api_name(self.entity.entity_class);
        let draft = crate::entity_events::build_draft(
            crate::entity_events::DraftEvent {
                action,
                entity: &entity_api,
                uuid_value,
                actor,
                version: version.as_ref(),
            },
            norm(&before),
            norm(&after),
            crate::entity_events::object_value(delta),
        );
        if let Err(exc) = port.emit(&draft).await {
            eprintln!(
                "[dal] entity event emission failed for {entity_api} {action} {uuid_value}: {exc}"
            );
        }
    }

    /// Re-reads the full internal row post-write and reorders it in
    /// entity-declaration order — the snapshot the domain event carries, same
    /// query anatomy as the reference (SELECT * re-read, never the write's
    /// RETURNING shape). A snapshot read failure degrades to no-event, never
    /// to a write failure.
    async fn event_snapshot(
        &self,
        wmeta: &crate::executor::WriteEntityMeta,
        uuid_value: &str,
    ) -> Option<OrderedObject> {
        let qualified = wmeta.qualified();
        match crate::entity_events::fetch_internal_row(self.client, &qualified, uuid_value).await {
            Ok(row) => crate::entity_events::create_ordered_snapshot(&wmeta.columns, row),
            Err(_) => None,
        }
    }

    // ── coercions — entity-service.ts byte-faithful ─────────────────────────

    /// JS Number(v) coercion semantics: "2" → 2, "2.5" non-integer rejection,
    /// bools rejected, absent/empty → fallback. Positive integers only.
    fn coerce_positive_int(v: Option<&Value>, name: &str, fallback: i64) -> ServiceResult<i64> {
        let raw = match v {
            None => return Ok(fallback),
            Some(Value::Null) => return Ok(fallback),
            Some(Value::Str(s)) if s.is_empty() => return Ok(fallback),
            Some(other) => other,
        };
        let n: Option<i64> = match raw {
            Value::Bool(_) => None,
            Value::Number(f) => {
                if f.fract() == 0.0 {
                    Some(*f as i64)
                } else {
                    None
                }
            }
            Value::BigInt(b) => i64::try_from(b).ok(),
            Value::Str(s) => {
                // JS Number(v): integer strings AND float strings parse;
                // non-integer floats reject on the is_integer check.
                if let Ok(i) = s.trim().parse::<i64>() {
                    Some(i)
                } else if let Ok(f) = s.trim().parse::<f64>() {
                    if f.fract() == 0.0 {
                        Some(f as i64)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        match n {
            Some(i) if i >= 1 => Ok(i),
            _ => Err(ServiceError::validation(format!(
                "Invalid {name} \"{}\" — must be a positive integer",
                display_query_scalar(v)
            ))),
        }
    }

    fn coerce_page_size(v: Option<&Value>, name: &str, fallback: i64) -> ServiceResult<i64> {
        let n = Self::coerce_positive_int(v, name, fallback)?;
        if n > PAGE_SIZE_MAX {
            return Err(ServiceError::page_size_exceeded(format!(
                "Invalid {name} \"{}\" — maximum is {PAGE_SIZE_MAX}",
                display_query_scalar(v)
            )));
        }
        Ok(n)
    }

    fn coerce_deleted_records(v: Option<&Value>) -> ServiceResult<String> {
        match v {
            None => Ok("EXCLUDED".to_string()),
            Some(Value::Null) => Ok("EXCLUDED".to_string()),
            Some(Value::Str(s)) if s.is_empty() => Ok("EXCLUDED".to_string()),
            Some(other) => {
                let raw = match other {
                    Value::Str(s) => s.clone(),
                    other => display_query_scalar(Some(other)),
                };
                let upper = raw.to_uppercase();
                match upper.as_str() {
                    "EXCLUDED" | "INCLUDED" | "ONLY" => Ok(upper),
                    _ => Err(ServiceError::validation(format!(
                        "Invalid deleted_records \"{raw}\" — must be one of: EXCLUDED, INCLUDED, ONLY"
                    ))),
                }
            }
        }
    }

    fn assert_sortable_key(&self, sort_key: &str) -> ServiceResult<()> {
        if !self.sortable.contains(sort_key) {
            let mut sorted: Vec<&String> = self.sortable.iter().collect();
            sorted.sort();
            return Err(ServiceError::validation(format!(
                "Invalid sort_key \"{sort_key}\" for {} — must be one of: {}",
                self.entity.entity_class,
                sorted
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        Ok(())
    }

    fn pg_type_of(&self, key: &str) -> Option<String> {
        self.entity
            .columns
            .iter()
            .find(|c| c.name == key)
            .map(|c| c.pg_type.to_string())
    }

    /// The ONE construction path (mirror of entity-service.ts ensureRamIndex) —
    /// whoever touches first constructs, the process-local registry reuses.
    /// Completeness invariant by construction: pre-warm writes ride the scan,
    /// post-warm writes ride the write-through.
    fn ensure_ram_index(&self) -> ServiceResult<std::sync::Arc<crate::ram_index::RamQueryIndex>> {
        if let Some(existing) =
            crate::ram_index::ram_index_for(self.entity.schema, self.entity.table)
        {
            return Ok(existing);
        }
        let custody = match &self.fle_custody {
            Some(c) => c.clone(),
            None => {
                return Err(ServiceError::internal(format!(
                    "FLE query-plane: {} carries hot secured columns but no custody port is configured — the RAM index cannot warm",
                    self.entity.entity_class
                )));
            }
        };
        let columns: Vec<crate::ram_index::RamColumn> = self
            .entity
            .columns
            .iter()
            .filter(|c| self.hot_secured_keys.contains(c.name))
            .map(|c| {
                let norm = crate::query_plane::normalize_pg_type(c.pg_type);
                crate::ram_index::RamColumn {
                    property_key: c.name.to_string(),
                    sql_name: c.name.to_string(),
                    // process-lifetime by design — see RamColumn.pg_type: the
                    // registry is immortal, these few normalized bytes leak once
                    // per hot column per process and never grow.
                    pg_type: if norm.is_empty() {
                        None
                    } else {
                        Some(Box::leak(norm.into_boxed_str()) as &'static str)
                    },
                }
            })
            .collect();
        let entity_api_name = self
            .meta
            .as_object()
            .and_then(|m| m.get("entity"))
            .and_then(Value::as_str);
        Ok(crate::ram_index::ram_index_ensure(
            self.entity.schema,
            self.entity.table,
            columns,
            crate::ram_index::RamPorts { custody },
            entity_api_name,
        ))
    }
}

// ─── filter translation — query/list-filters.ts byte-faithful ───────────────

impl<'a> EntityService<'a> {
    /// typed-value validation — cheap string checks at translate time, never
    /// a PG cast error surfacing as a 500.
    fn assert_filter_value_type(
        &self,
        field_key: &str,
        value: &Value,
        pg_type: &str,
    ) -> ServiceResult<()> {
        let elements: Vec<&Value> = match value {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        let norm = normalize_pg_type(pg_type);
        for el in elements {
            if el.is_null() {
                continue;
            }
            let s = match el {
                Value::Str(txt) => txt.trim().to_string(),
                Value::Number(n) => format!("{n}"),
                Value::Bool(b) => b.to_string(),
                Value::BigInt(b) => b.to_string(),
                _ => String::new(),
            };
            let (ok, expected) = if INT_PG.contains(&norm.as_str()) {
                let ok = match el {
                    Value::Number(n) => n.fract() == 0.0,
                    Value::BigInt(_) => true,
                    Value::Str(txt) => {
                        let t = txt.trim();
                        !t.is_empty()
                            && t.chars().enumerate().all(|(i, c)| {
                                c.is_ascii_digit() || (i == 0 && (c == '+' || c == '-'))
                            })
                    }
                    _ => false,
                };
                (ok, "integer")
            } else if NUMERIC_PG.contains(&norm.as_str()) {
                let ok = match el {
                    Value::Number(_) | Value::BigInt(_) | Value::Decimal(_) => true,
                    Value::Str(txt) => {
                        !txt.trim().is_empty()
                            && txt
                                .trim()
                                .parse::<f64>()
                                .map(|f| !f.is_nan())
                                .unwrap_or(false)
                    }
                    _ => false,
                };
                (ok, "number")
            } else if norm == "bool" || norm == "boolean" {
                let ok = matches!(el, Value::Bool(_)) || s == "true" || s == "false";
                (ok, "boolean")
            } else if TEMPORAL_PG.contains(&norm.as_str()) {
                // Date.parse semantics approximation: ISO-ish strings parse.
                let bytes = s.as_bytes();
                let ok = s.len() >= 10
                    && bytes[0].is_ascii_digit()
                    && bytes[1].is_ascii_digit()
                    && bytes[2].is_ascii_digit()
                    && bytes[3].is_ascii_digit()
                    && bytes[4] == b'-'
                    && bytes[5].is_ascii_digit()
                    && bytes[6].is_ascii_digit()
                    && bytes[7] == b'-'
                    && bytes[8].is_ascii_digit()
                    && bytes[9].is_ascii_digit();
                (ok, "date/time")
            } else if norm == "uuid" {
                (is_uuid_wire(&s), "uuid")
            } else {
                continue;
            };
            if !ok {
                return Err(ServiceError::validation(format!(
                    "Invalid filter value {} for \"{field_key}\" — expected {expected}",
                    ext_json_small(el)
                )));
            }
        }
        Ok(())
    }

    /// translateFilterConditions — fail-closed field/op validation, null-test
    /// normalization, LIKE wrapping, typed-value validation; group semantics:
    /// single condition → AND-group; multiple → inner connector-group wrapped
    /// in an AND group (the wire result is identical — one grouped bundle).
    fn translate_filters(
        &self,
        conditions: &[Value],
        connector: &str,
    ) -> ServiceResult<Option<Vec<FilterExpr>>> {
        let mut exprs = Vec::new();
        for cond in conditions {
            let obj = cond.as_object();
            let op = obj
                .and_then(|o| o.get("op"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let field_key = obj
                .and_then(|o| o.get("field"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !DEFAULT_VALID_OPS.contains(&op) {
                return Err(ServiceError::validation(format!(
                    "Invalid filter op \"{op}\" — allowed: {}",
                    DEFAULT_VALID_OPS.join(", ")
                )));
            }
            let mut allowed = self.filterable.clone();
            allowed.insert("uuid".to_string());
            if !allowed.contains(field_key) {
                let mut sorted: Vec<&String> = allowed.iter().collect();
                sorted.sort();
                return Err(ServiceError::validation(format!(
                    "Invalid filter field \"{field_key}\" — allowed: {}",
                    sorted
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            let mut value = obj
                .and_then(|o| o.get("value"))
                .cloned()
                .unwrap_or(Value::Null);
            let mut eff_op = op.to_string();
            if op == "IS NULL" {
                eff_op = "IS".to_string();
                value = Value::Null;
            } else if op == "IS NOT NULL" {
                eff_op = "IS NOT".to_string();
                value = Value::Null;
            }
            if (op == "ILIKE" || op == "LIKE")
                && let Value::Str(txt) = &value
                && !txt.contains('%')
            {
                value = Value::string(format!("%{txt}%"));
            }
            if op == "BETWEEN" {
                let is_pair_list = matches!(&value, Value::Array(_));
                if let Value::Object(map) = &value {
                    if map.get("start").is_some() && map.get("end").is_some() {
                        let start = map.get("start").cloned().unwrap_or(Value::Null);
                        let end = map.get("end").cloned().unwrap_or(Value::Null);
                        if start.is_null() || end.is_null() {
                            return Err(ServiceError::validation(format!(
                                "BETWEEN on \"{field_key}\" needs both start and end"
                            )));
                        }
                        value = Value::Array(vec![start, end]);
                    } else if !is_pair_list {
                        return Err(ServiceError::validation(format!(
                            "BETWEEN on \"{field_key}\" needs {{start,end}} or [start,end]"
                        )));
                    }
                } else if !is_pair_list {
                    return Err(ServiceError::validation(format!(
                        "BETWEEN on \"{field_key}\" needs {{start,end}} or [start,end]"
                    )));
                }
            }
            if !VALUE_UNCHECKED_OPS.contains(&op)
                && let Some(pg) = self.pg_type_of(field_key)
            {
                self.assert_filter_value_type(field_key, &value, &pg)?;
            }
            exprs.push(fv(field_key, &eff_op, value, connector));
        }
        if exprs.is_empty() {
            return Ok(None);
        }
        if exprs.len() == 1 {
            return Ok(Some(vec![group(exprs, "AND")]));
        }
        Ok(Some(vec![group(vec![group(exprs, connector)], "AND")]))
    }

    // ── search — entity-service.ts buildListFilters search branch ──────────

    async fn build_search_filter(
        &self,
        q: &Value,
        ref_shape: Option<&RefDisplayShape>,
    ) -> ServiceResult<Option<FilterExpr>> {
        let search_raw = q.as_object().and_then(|o| o.get("search"));
        let search_text = match search_raw {
            Some(Value::Str(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(Value::Number(n)) => format!("{n}"),
            _ => return Ok(None),
        };
        let (needle, true_chars, has_escaped) = build_ilike_needle(&search_text);

        let search_in = q.as_object().and_then(|o| o.get("search_in"));
        let mut fields: Vec<String> = Vec::new();
        match search_in {
            None => {
                for f in &self.searchable_scope {
                    fields.push(f.clone());
                }
            }
            Some(Value::Array(items)) => {
                for it in items {
                    if let Some(s) = it.as_str() {
                        fields.push(s.to_string());
                    }
                }
            }
            Some(Value::Str(s)) => fields.push(s.clone()),
            _ => {}
        }
        // csv flattening — "a,b" splits into two scopes.
        let mut flat = Vec::new();
        for f in &fields {
            for part in f.split(',') {
                flat.push(part.to_string());
            }
        }
        let fields = flat;

        let mut allowed = self.searchable_scope.clone();
        allowed.insert("uuid".to_string());
        for ac in &self.actor_columns {
            allowed.insert(ac.clone());
        }
        // W-REFJOIN — a column carrying an active display join is searchable
        // on its `{key}_name` surface by construction (entity-service.ts:1398).
        let empty_keys = std::collections::HashSet::new();
        let empty_sql = std::collections::HashMap::new();
        let (ref_name_keys, ref_display_sql) = match ref_shape {
            Some(rs) => (&rs.2, &rs.3),
            None => (&empty_keys, &empty_sql),
        };
        for nk in ref_name_keys.iter() {
            allowed.insert(nk.clone());
        }
        let rejected: Vec<String> = fields
            .iter()
            .filter(|f| !allowed.contains(*f))
            .cloned()
            .collect();
        if !rejected.is_empty() {
            let mut sorted: Vec<&String> = allowed.iter().collect();
            sorted.sort();
            return Err(ServiceError::validation(format!(
                "Invalid search_in {} for {} — must be one of: {}",
                ext_json_small(&Value::Array(
                    rejected.iter().map(|r| Value::string(r.clone())).collect()
                )),
                self.entity.entity_class,
                sorted
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        if fields.is_empty() {
            return Err(ServiceError::validation(format!(
                "Entity {} exposes no searchable fields — `search` cannot be evaluated",
                self.entity.entity_class
            )));
        }
        let can_search = true_chars >= 3 || (has_escaped && true_chars >= 1);
        if !can_search {
            return Ok(Some(group(vec![raw("1", "=", "0")], "AND")));
        }
        let looks_like_uuid = is_uuid_wire(&search_text);
        let base_ref = self.entity_qualified();
        let mut ors = Vec::new();
        let mut secured_search_keys: Vec<String> = Vec::new();
        for f in &fields {
            if !allowed.contains(f) {
                continue;
            }
            if f == "uuid" {
                if looks_like_uuid {
                    ors.push(fv("uuid", "=", Value::string(&search_text), "OR"));
                } else {
                    ors.push(fv("uuid", "ILIKE", Value::string(&needle), "OR"));
                }
                continue;
            }
            if self.actor_columns.contains(f) {
                // joined-name search: the display expression COALESCE'd onto
                // the raw column text — same fallback as the *_name projection.
                let alias = actor_alias(f);
                let col_ref = format!("{base_ref}.{}", quote_ident(f));
                let (svc_name_sql, _m) = svc_resolution_sql(&col_ref);
                let display_sql = format!(
                    "COALESCE({}.\"display_name\", {svc_name_sql})",
                    quote_ident(alias)
                );
                ors.push(FilterExpr::Expr {
                    left_sql: format!("COALESCE({display_sql}, {col_ref}::text)"),
                    op: "ILIKE".to_string(),
                    right_sql: "%s ESCAPE '#'".to_string(),
                    right_params: vec![Value::string(&needle)],
                });
                continue;
            }
            if ref_name_keys.contains(f) {
                // domain ref joined-name search (RS-W39 — mirror of
                // entity-service.ts:1439): the search matches the DISPLAYED
                // surface the user reads, COALESCE'd onto the raw uuid text —
                // same fallback shape as the *_name projection, so searching
                // an orphan uuid fragment still finds the row.
                if let Some(display_sql) = ref_display_sql.get(f) {
                    ors.push(FilterExpr::Expr {
                        left_sql: format!(
                            "COALESCE({display_sql}, {base_ref}.{}::text)",
                            quote_ident(f)
                        ),
                        op: "ILIKE".to_string(),
                        right_sql: "%s ESCAPE '#'".to_string(),
                        right_params: vec![Value::string(&needle)],
                    });
                    continue;
                }
            }
            if self.hot_secured_keys.contains(f) {
                // RAM query index plane (piece 6): the ciphertext can never be
                // ILIKE'd in SQL — the secured branches leave the SQL OR-group
                // and evaluate in RAM; their matches re-enter as ONE uuid-IN
                // branch inside the same OR, so cross-plane semantics stay a
                // plain union — exact SQL truth, never an approximation.
                secured_search_keys.push(f.clone());
                continue;
            }
            ors.push(fv(f, "ILIKE", Value::string(&needle), "OR"));
        }
        if !secured_search_keys.is_empty() {
            let index = self.ensure_ram_index()?;
            let mut union: Vec<String> = Vec::new();
            let mut seen = HashSet::new();
            for key in &secured_search_keys {
                for u in index
                    .evaluate(self.client, key, "ILIKE", &Value::string(&needle))
                    .await
                    .map_err(dal_to_service)?
                {
                    if seen.insert(u.clone()) {
                        union.push(u);
                    }
                }
            }
            if !union.is_empty() {
                ors.push(fv(
                    "uuid",
                    "IN",
                    Value::Array(union.iter().map(|u| Value::string(u.clone())).collect()),
                    "OR",
                ));
            }
        }
        if !ors.is_empty() {
            return Ok(Some(group(ors, "OR")));
        }
        if !secured_search_keys.is_empty() {
            // scope entirely secured + zero matches — the honest empty answer,
            // never an unfiltered match-all
            return Ok(Some(group(vec![raw("1", "=", "0")], "AND")));
        }
        Ok(None)
    }

    fn entity_qualified(&self) -> String {
        format!(
            "{}.{}",
            quote_ident(self.entity.schema),
            quote_ident(self.entity.table)
        )
    }
}

/// The ref-display join resolution bundle — joins, projections, name-keys
/// and the per-column render SQL of one list execution. Factored per clippy
/// type-complexity: the shape is one logical unit, never four separate collections.
type RefDisplayShape = (
    Vec<(String, String, String)>,
    Vec<String>,
    std::collections::HashSet<String>,
    std::collections::HashMap<String, String>,
);

/// the invariant composition inputs of one list execution — everything
/// build_select needs except limit/offset, grouped so the page run and the
/// out-of-range probe share one shape.
struct ListShape {
    base_ref: String,
    projections: Vec<String>,
    joins: Vec<(String, String, String)>,
    filters: Vec<FilterExpr>,
    deleted_mode: String,
    has_deleted_at: bool,
    sorting: Vec<(String, String)>,
}

// ─── shape: projections + joins for the actor display columns ───────────────

impl<'a> EntityService<'a> {
    /// Per-request resolution of the domain ref display joins — mirror of
    /// entity-service.ts refDisplayJoinsFor (lines 1017-1088), NEVER frozen at
    /// construction (the reference rebuilds joinsFor() per request exactly
    /// because the registry warms after construction).
    ///
    /// Returns (joins, projections, name_keys, display_sql_by_col) — the SQL
    /// surface plus the sort/search integration facts. Skip rules verbatim:
    /// clone/audit/deletable columns never join as domain refs; unregistered
    /// target or null display → no join, NO `_name` key at all — the honest
    /// structural degradation; cross-schema targets outside the shared-table
    /// exemption are segregation-refused, silently. Secured-template targets
    /// skip the SQL render (ciphertext can never SQL-render — the app-side
    /// composition pass is the fle-family debt, ledgered scope boundary).
    fn ref_display_shape(&self) -> RefDisplayShape {
        let mut joins = Vec::new();
        let mut projections = Vec::new();
        let mut name_keys = std::collections::HashSet::new();
        let mut display_sql_by_col = std::collections::HashMap::new();
        let shared: std::collections::HashSet<String> =
            crate::schema_domain::schema_domain_shared_tables()
                .into_iter()
                .collect();
        let base_ref = self.entity_qualified();
        for c in self.entity.columns {
            let Some(ref_entity) = c.ref_entity else {
                continue;
            };
            if c.clone_facet.is_some() {
                continue;
            }
            if c.audit.is_some() || c.deletable.is_some() {
                continue;
            }
            let Some(target) = crate::entity_registry::lookup_entity_service(ref_entity) else {
                continue;
            };
            let Some(template) = target.display.clone() else {
                continue;
            };
            let tdecl = target.entity;
            if tdecl.schema != self.entity.schema && !shared.contains(tdecl.table) {
                continue;
            }
            let tuid = tdecl
                .columns
                .iter()
                .find(|tc| tc.name == "uuid" || tc.unique)
                .map(|tc| tc.name);
            let Some(tuid) = tuid else { continue };
            let keys = crate::display_template::display_template_keys(&template);
            let secured_target = keys.iter().any(|k| {
                tdecl
                    .columns
                    .iter()
                    .any(|tc| tc.name == k.as_str() && tc.field_secured)
            });
            if secured_target {
                continue; // app-side composition owns this display — never SQL
            }
            let alias = format!("ref_{}", c.name);
            let display_sql =
                match crate::display_template::render_display_template(&template, tdecl, &alias) {
                    Ok(sql) => sql,
                    Err(_) => continue, // template validated at registration — never here
                };
            joins.push((
                format!("{}.{}", quote_ident(tdecl.schema), quote_ident(tdecl.table)),
                alias.clone(),
                format!(
                    "{}.{} = {base_ref}.{}",
                    quote_ident(&alias),
                    quote_ident(tuid),
                    quote_ident(c.name)
                ),
            ));
            projections.push(format!(
                "COALESCE({display_sql}, {base_ref}.{}::text) AS {}",
                quote_ident(c.name),
                quote_ident(&format!("{}_name", c.name))
            ));
            name_keys.insert(c.name.to_string());
            display_sql_by_col.insert(c.name.to_string(), display_sql);
        }
        (joins, projections, name_keys, display_sql_by_col)
    }

    /// SELECT projections in contract order: physical columns minus the
    /// surrogate PK in declaration order, then per actor column the display
    /// COALESCE + the two verdict projections — join order created → updated
    /// → deleted, mirroring buildAuditableJoinsSelective emission.
    fn list_shape(
        &self,
        ref_shape: Option<&RefDisplayShape>,
    ) -> (Vec<String>, Vec<(String, String, String)>) {
        let base_ref = self.entity_qualified();
        let mut projections = Vec::new();
        for c in self.entity.columns {
            if c.key && !c.unique && c.name != "uuid" {
                continue; // surrogate id — join plumbing, never wire
            }
            // writeMode:"only" (W-WMODE.1 — mirror of projectAllExceptSurrogateId,
            // entity-service.ts:708-722): write-never-read — excluded from EVERY
            // projection this shared builder feeds, so PG never returns it on
            // generic paths and no downstream strip logic is ever load-bearing.
            // The only escape is explicit code-authored leaf reads.
            if c.write_mode == Some("only") {
                continue;
            }
            // FLE (W-FLE.4 mirror of renderProjection): secured columns route
            // to the ext join alias — the base table physically cannot carry
            // them; rows come back ciphertext-shaped and the decrypt edge
            // opens them at this service boundary.
            if c.field_secured {
                projections.push(format!(
                    "{}.{}",
                    crate::executor::FLE_ALIAS,
                    quote_ident(c.name)
                ));
                continue;
            }
            projections.push(format!("{base_ref}.{}", quote_ident(c.name)));
        }
        let mut joins = Vec::new();
        // FLE ext join — census-driven (mirror of fleJoin): only when the
        // entity declares secured columns, cost-isolation by construction.
        if self.entity.columns.iter().any(|c| c.field_secured) {
            let ext = format!(
                "{}.{}",
                quote_ident(self.entity.schema),
                quote_ident(&format!("{}_pii", self.entity.table))
            );
            joins.push((
                ext,
                crate::executor::FLE_ALIAS.to_string(),
                format!(
                    "{}.{} = {base_ref}.{}",
                    crate::executor::FLE_ALIAS,
                    quote_ident("entity_uuid"),
                    quote_ident("uuid")
                ),
            ));
        }
        for col in &self.actor_columns {
            let alias = actor_alias(col);
            let col_ref = format!("{base_ref}.{}", quote_ident(col));
            // user join — text equality both ways: a non-uuid actor never
            // matches, never errors (auditable-joins.ts castRightTo/LeftTo
            // text). The service resolution is NOT a join anymore — scalar
            // subqueries inside the projections, fanout impossible by
            // construction.
            joins.push((
                "\"public\".\"user_profiles\"".to_string(),
                alias.to_string(),
                format!(
                    "{col_ref}::text = {}.{}::text",
                    quote_ident(alias),
                    quote_ident("uuid")
                ),
            ));
        }
        // display + verdict projections per actor column — the user join
        // carries all three, mirroring the reference emission.
        for col in &self.actor_columns {
            let alias = actor_alias(col);
            let col_ref = format!("{base_ref}.{}", quote_ident(col));
            let (svc_name_sql, svc_match_sql) = svc_resolution_sql(&col_ref);
            let display_sql = format!(
                "COALESCE({}.\"display_name\", {svc_name_sql})",
                quote_ident(alias)
            );
            projections.push(format!(
                "COALESCE({display_sql}, {col_ref}::text) AS {}",
                quote_ident(&format!("{col}_name"))
            ));
            projections.push(format!(
                "CASE WHEN {}.\"uuid\" IS NOT NULL THEN 'user_profile' \
                 WHEN {svc_match_sql} THEN 'service_registry' END AS {}",
                quote_ident(alias),
                quote_ident(&format!("{col}_ref_entity"))
            ));
            projections.push(format!(
                "CASE WHEN {}.\"uuid\" IS NOT NULL THEN {col_ref} \
                 WHEN {svc_match_sql} THEN split_part({col_ref}, ':', 2) END AS {}",
                quote_ident(alias),
                quote_ident(&format!("{col}_ref_key"))
            ));
        }
        // ── domain @Ref display joins (RS-W39) — per-request resolution,
        // appended AFTER the actor machinery exactly like the reference
        // joinsFor() emission order (auditable joins, then refDisplayJoinsFor).
        let owned;
        let rs = match ref_shape {
            Some(rs) => rs,
            None => {
                owned = self.ref_display_shape();
                &owned
            }
        };
        joins.extend(rs.0.iter().cloned());
        projections.extend(rs.1.iter().cloned());
        (projections, joins)
    }

    /// The FLE decrypt edge (W-FLE.4 mirror): ciphertext rows transition to
    /// plaintext ONCE, here, at the service boundary — after the SQL
    /// composition, before the wire shaping. Zero-cost for rows without
    /// ciphertext and entities without secured columns; fail-closed when
    /// ciphertext meets a missing custody port.
    async fn open_secured_edge(&self, rows: &mut [Value]) -> ServiceResult<()> {
        let secured_keys: Vec<String> = self
            .entity
            .columns
            .iter()
            .filter(|c| c.field_secured)
            .map(|c| c.name.to_string())
            .collect();
        if secured_keys.is_empty() || rows.is_empty() {
            return Ok(());
        }
        let mut objs: Vec<OrderedObject> = Vec::new();
        let mut present = false;
        for row in rows.iter() {
            if let Value::Object(o) = row {
                if crate::field_read_path::row_carries_ciphertext(o, &secured_keys) {
                    present = true;
                }
                objs.push(o.clone());
            } else {
                objs.push(OrderedObject::new());
            }
        }
        if !present {
            return Ok(());
        }
        crate::field_read_path::open_rows_secured_in_place(
            self.entity.schema,
            &mut objs,
            &secured_keys,
            self.fle_custody.as_deref(),
            self.client,
        )
        .await
        .map_err(|e| {
            ServiceError::internal(format!(
                "{}: {}",
                e.js_name.unwrap_or("DalError"),
                e.message
            ))
        })?;
        crate::field_read_path::deserialize_secured_scalars_in_place(
            &mut objs,
            &secured_keys,
            &|k| {
                self.entity
                    .columns
                    .iter()
                    .find(|c| c.name == k)
                    .map(|c| c.pg_type)
            },
        );
        for (row, obj) in rows.iter_mut().zip(objs) {
            if matches!(row, Value::Object(_)) {
                *row = Value::Object(obj);
            }
        }
        Ok(())
    }

    // ── the list operation — entity-service.ts byte-faithful ───────────────

    pub async fn list(&self, q: &Value) -> ServiceResult<Value> {
        let page = Self::coerce_positive_int(q.as_object().and_then(|o| o.get("page")), "page", 1)?;
        let page_size = Self::coerce_page_size(
            q.as_object().and_then(|o| o.get("page_size")),
            "page_size",
            25,
        )?;
        let table_cfg = self
            .meta
            .as_object()
            .and_then(|m| m.get("table"))
            .and_then(Value::as_object);
        let default_sort = table_cfg
            .and_then(|t| t.get("default_sort"))
            .and_then(Value::as_object);
        // js-or semantics: empty strings are falsy and fall through the chain.
        let truthy_str = |v: Option<&Value>| match v.and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Some(s.to_string()),
            _ => None,
        };
        let sort_key = truthy_str(q.as_object().and_then(|o| o.get("sort_key")))
            .or_else(|| truthy_str(default_sort.and_then(|d| d.get("key"))))
            .unwrap_or_else(|| "updated_at".to_string());
        let sort_dir_raw = truthy_str(q.as_object().and_then(|o| o.get("sort_dir")))
            .or_else(|| truthy_str(default_sort.and_then(|d| d.get("dir"))))
            .unwrap_or_else(|| "desc".to_string());
        let sort_dir = if sort_dir_raw.to_uppercase() == "ASC" {
            "ASC"
        } else {
            "DESC"
        };
        self.assert_sortable_key(&sort_key)?;
        // FLE query-oracle (W-FLE.4, refined W-FLE.5 — mirror of the reference
        // extraction): a COLD secured sort key fails fast typed HERE — never the
        // raw missing-column SQL error. A HOT key leaves the SQL plane entirely:
        // the RAM sort plane below answers it (piece 6 ratified).
        if self
            .entity
            .columns
            .iter()
            .any(|c| c.field_secured && c.name == sort_key.as_str())
            && !self.hot_secured_keys.contains(&sort_key)
        {
            return Err(ServiceError::fle_secured_query("sort", &sort_key));
        }

        // ONE per-request ref-join resolution (RS-W39 — mirror of the
        // reference joinsFor() rebuilt per request): search, sort, shape all
        // consume the same facts, so the registry is consulted exactly once.
        let ref_shape = self.ref_display_shape();

        let mut filters: Vec<FilterExpr> = Vec::new();
        if let Some(search_filter) = self.build_search_filter(q, Some(&ref_shape)).await? {
            filters.push(search_filter);
        }
        if let Some(Value::Array(conds)) = q.as_object().and_then(|o| o.get("filters"))
            && !conds.is_empty()
        {
            // RAM query index plane (piece 6): evaluate every hot-secured
            // condition in RAM with SQL-operator fidelity, combine per the group
            // connector, and inject the result as ONE synthetic `uuid IN`
            // condition INSIDE the single translation — connector composition
            // stays in the one chokepoint, exact by construction.
            let connector = q
                .as_object()
                .and_then(|o| o.get("connector"))
                .and_then(Value::as_str)
                .unwrap_or("AND");
            let mut secured_conds: Vec<&Value> = Vec::new();
            let mut plain_conds: Vec<Value> = Vec::new();
            for c in conds {
                let field = c
                    .as_object()
                    .and_then(|o| o.get("field"))
                    .and_then(Value::as_str);
                match field {
                    Some(f) if self.hot_secured_keys.contains(f) => secured_conds.push(c),
                    _ => plain_conds.push(c.clone()),
                }
            }
            let mut impossible_secured = false;
            let mut synthetic_uuid_cond: Option<Value> = None;
            if !secured_conds.is_empty() {
                let index = self.ensure_ram_index()?;
                let connector_upper = connector.to_uppercase();
                let mut sets: Vec<Vec<String>> = Vec::new();
                for c in &secured_conds {
                    let obj = c.as_object();
                    let field = obj
                        .and_then(|o| o.get("field"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let op = obj
                        .and_then(|o| o.get("op"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let value = obj
                        .and_then(|o| o.get("value"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let wrapped = wrap_substring_like(op, &value);
                    sets.push(
                        index
                            .evaluate(self.client, field, op, &wrapped)
                            .await
                            .map_err(dal_to_service)?,
                    );
                }
                let combined = combine_uuid_sets(&sets, &connector_upper);
                if !combined.is_empty() {
                    synthetic_uuid_cond = Some(Value::object([
                        ("field".to_string(), Value::string("uuid")),
                        ("op".to_string(), Value::string("IN")),
                        (
                            "value".to_string(),
                            Value::Array(
                                combined.iter().map(|u| Value::string(u.clone())).collect(),
                            ),
                        ),
                    ]));
                } else if connector_upper != "OR" {
                    impossible_secured = true; // AND with empty secured intersection — the honest empty answer
                }
            }
            if impossible_secured {
                filters.push(group(vec![raw("1", "=", "0")], "AND"));
            } else {
                let mut conditions = plain_conds;
                if let Some(synth) = synthetic_uuid_cond {
                    conditions.push(synth);
                }
                if !conditions.is_empty() {
                    let cond_refs: Vec<Value> = conditions;
                    if let Some(translated) = self.translate_filters(&cond_refs, connector)? {
                        filters.extend(translated);
                    }
                }
            }
        }

        let deleted_mode =
            Self::coerce_deleted_records(q.as_object().and_then(|o| o.get("deleted_records")))?;
        let (projections, joins) = self.list_shape(Some(&ref_shape));
        let base_ref = self.entity_qualified();

        // sorting — joined-name keys order on the projected *_name alias (the
        // surface the FE shows), never the raw actor token.
        let sorting: Vec<(String, String)> = if self.actor_columns.contains(&sort_key) {
            vec![(
                quote_ident(&format!("{sort_key}_name")),
                sort_dir.to_string(),
            )]
        } else {
            vec![(
                format!("{base_ref}.{}", quote_ident(&sort_key)),
                sort_dir.to_string(),
            )]
        };

        let has_deleted_at = self
            .entity
            .columns
            .iter()
            .any(|c| matches!(c.deletable, Some("deleted_at")));

        let pg_type_of = |key: &str| self.pg_type_of(key);

        // ── RAM index plane: secured sort keys (piece 6) ─────────────────
        // SQL can never order ciphertext — when the sort key is a hot secured
        // column the ordering comes from the index. Execution: the SQL plane
        // narrows the rows (uuid-IN injections + plaintext predicates +
        // deleted composition, no pagination, no ORDER BY), the index orders
        // the survivors, the page slices in memory. Decrypt stays page-bounded
        // (piece 5) — only the sliced rows open.
        if self.hot_secured_keys.contains(&sort_key) {
            let index = self.ensure_ram_index()?;
            let empty_sorting: Vec<(String, String)> = Vec::new();
            let (sql, params) = build_select(
                &base_ref,
                &projections,
                &joins,
                &filters,
                &deleted_mode,
                has_deleted_at,
                &empty_sorting,
                None,
                0,
                false,
                &pg_type_of,
            )
            .map_err(ServiceError::internal)?;
            let mut all_rows = self.run_select(&sql, &params).await?;
            let mut survivors: HashSet<String> = HashSet::new();
            for r in &all_rows {
                if let Some(u) = r
                    .as_object()
                    .and_then(|o| o.get("uuid"))
                    .and_then(Value::as_str)
                {
                    survivors.insert(u.to_string());
                }
            }
            let ordered_uuids = index
                .sort_uuids(self.client, &sort_key, sort_dir, Some(&survivors))
                .await
                .map_err(dal_to_service)?;
            let mut position: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            for (i, u) in ordered_uuids.iter().enumerate() {
                position.insert(u.clone(), i);
            }
            let maxint = 9007199254740991usize; // Number.MAX_SAFE_INTEGER — the missing-position sentinel
            all_rows.sort_by(|a, b| {
                let pa = a
                    .as_object()
                    .and_then(|o| o.get("uuid"))
                    .and_then(Value::as_str)
                    .and_then(|u| position.get(u).copied())
                    .unwrap_or(maxint);
                let pb = b
                    .as_object()
                    .and_then(|o| o.get("uuid"))
                    .and_then(Value::as_str)
                    .and_then(|u| position.get(u).copied())
                    .unwrap_or(maxint);
                pa.cmp(&pb)
            });
            let total = all_rows.len() as i64;
            let start = ((page - 1) * page_size) as usize;
            let end = (start + page_size as usize).min(all_rows.len());
            let mut page_rows: Vec<Value> = if start >= all_rows.len() {
                Vec::new()
            } else {
                all_rows[start..end].to_vec()
            };
            if page_rows.is_empty() && page > 1 && total > 0 {
                let last_page = (total + page_size - 1) / page_size;
                return Err(ServiceError::page_out_of_range(format!(
                    "Invalid page {page} — {total} record(s) fit {last_page} page(s)"
                )));
            }
            // FLE decrypt edge — page-bounded exactly like the reference:
            // only the sliced rows open (piece 5), ciphertext never crosses.
            self.open_secured_edge(&mut page_rows).await?;
            let mut out_rows = Vec::new();
            for row in page_rows {
                if let Value::Object(obj) = row {
                    let mut shaped = OrderedObject::new();
                    for (k, v) in obj.iter() {
                        shaped.insert(k, to_dto_value(v));
                    }
                    out_rows.push(Value::Object(shaped));
                }
            }
            let mut out = OrderedObject::new();
            out.insert("rows", Value::Array(out_rows));
            out.insert("page", Value::Number(page as f64));
            out.insert("page_size", Value::Number(page_size as f64));
            out.insert("total", Value::bigint(total));
            return Ok(Value::Object(out));
        }

        // one composed-and-executed page — build_select re-renders per call
        // exactly like the reference closure (cheap, deterministic); only
        // limit/offset vary between the page run and the probe.
        async fn run_page(
            svc: &EntityService<'_>,
            shape: &ListShape,
            pg_type_of: &(dyn Fn(&str) -> Option<String> + Send + Sync),
            p: i64,
            ps: i64,
        ) -> ServiceResult<Vec<Value>> {
            let (sql, params) = build_select(
                &shape.base_ref,
                &shape.projections,
                &shape.joins,
                &shape.filters,
                &shape.deleted_mode,
                shape.has_deleted_at,
                &shape.sorting,
                Some(ps),
                ps * (p - 1),
                true,
                pg_type_of,
            )
            .map_err(ServiceError::internal)?;
            svc.run_select(&sql, &params).await
        }

        let shape = ListShape {
            base_ref,
            projections,
            joins,
            filters,
            deleted_mode,
            has_deleted_at,
            sorting,
        };
        let mut rows = run_page(self, &shape, &pg_type_of, page, page_size).await?;
        // FLE decrypt edge — ciphertext never crosses this boundary.
        self.open_secured_edge(&mut rows).await?;
        let mut total: i64 = 0;
        if !rows.is_empty() {
            total = match rows[0].as_object().and_then(|o| o.get("_total_records")) {
                Some(Value::BigInt(b)) => i64::try_from(b).unwrap_or(0),
                Some(Value::Number(n)) => *n as i64,
                _ => 0,
            };
        } else if page > 1 {
            // empty non-first page: legitimate empty filter OR out-of-range —
            // the window count cannot distinguish; one page-1 probe resolves.
            let probe = run_page(self, &shape, &pg_type_of, 1, 1).await?;
            let probe_total: i64 = if probe.is_empty() {
                0
            } else {
                match probe[0].as_object().and_then(|o| o.get("_total_records")) {
                    Some(Value::BigInt(b)) => i64::try_from(b).unwrap_or(0),
                    Some(Value::Number(n)) => *n as i64,
                    _ => 0,
                }
            };
            if probe_total > 0 {
                total = probe_total;
                let last_page = if total == 0 {
                    1
                } else {
                    (total + page_size - 1) / page_size
                };
                return Err(ServiceError::page_out_of_range(format!(
                    "Invalid page {page} — {total} record(s) fit {last_page} page(s)"
                )));
            }
        }

        let mut out_rows = Vec::new();
        for row in rows {
            if let Value::Object(obj) = row {
                let mut shaped = OrderedObject::new();
                for (k, v) in obj.iter() {
                    if k == "_total_records" {
                        continue;
                    }
                    shaped.insert(k, to_dto_value(v));
                }
                out_rows.push(Value::Object(shaped));
            }
        }
        let mut out = OrderedObject::new();
        out.insert("rows", Value::Array(out_rows));
        out.insert("page", Value::Number(page as f64));
        out.insert("page_size", Value::Number(page_size as f64));
        out.insert("total", Value::bigint(total));
        Ok(Value::Object(out))
    }

    /// The by-uuid door — mirror of entity-service.ts get: the reference reads
    /// through the FULL read composition (projections + display joins), never
    /// the write-executor find: the row carries the actor ref enrichment
    /// triplets exactly like the list rows, the surrogate id never reaches
    /// the wire. writeMode:"only" exclusion is inherited from the shared
    /// list_shape — the service plane never projects never-read columns.
    pub async fn get(&self, uuid: &str) -> ServiceResult<Value> {
        let (projections, joins) = self.list_shape(None);
        let base_ref = self.entity_qualified();
        let has_deleted_at = self
            .entity
            .columns
            .iter()
            .any(|c| matches!(c.deletable, Some("deleted_at")));
        let conditions = vec![Value::object([
            ("field".to_string(), Value::string("uuid")),
            ("op".to_string(), Value::string("=")),
            ("value".to_string(), Value::string(uuid)),
        ])];
        let translated = self
            .translate_filters(&conditions, "AND")?
            .unwrap_or_default();
        let pg_type_of = |key: &str| self.pg_type_of(key);
        let (sql, params) = build_select(
            &base_ref,
            &projections,
            &joins,
            &translated,
            "EXCLUDED",
            has_deleted_at,
            &[],
            Some(1),
            0,
            false,
            &pg_type_of,
        )
        .map_err(ServiceError::internal)?;
        let mut rows = self.run_select(&sql, &params).await?;
        // FLE decrypt edge — ciphertext never crosses this boundary.
        self.open_secured_edge(&mut rows).await?;
        if rows.is_empty() {
            return Err(ServiceError::not_found(format!(
                "No {} found with uuid {uuid}",
                self.entity.table
            )));
        }
        let row = rows.into_iter().next().unwrap();
        if let Value::Object(obj) = row {
            let mut shaped = OrderedObject::new();
            for (k, v) in obj.iter() {
                shaped.insert(k, to_dto_value(v));
            }
            return Ok(Value::Object(shaped));
        }
        Err(ServiceError::internal(
            "get: row decode shape unexpected".to_string(),
        ))
    }

    /// Execute one composed SELECT — params bind type-exact per target column
    /// (the tokio-postgres strictness; the psycopg type-unknown adaptation is
    /// reproduced by per-column typed binding, semantics identical).
    async fn run_select(
        &self,
        sql: &str,
        params: &[(Value, Option<String>)],
    ) -> ServiceResult<Vec<Value>> {
        let mut bound: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        for (value, pg_type) in params {
            let typed = crate::executor::bind_typed(value, pg_type.as_deref().unwrap_or("text"))
                .map_err(ServiceError::internal)?;
            bound.push(typed);
        }
        let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            bound.iter().map(|b| b.as_ref() as _).collect();
        let rows = self
            .client
            .query(sql, &refs)
            .await
            .map_err(|e| ServiceError::internal(format!("query failed: {e}")))?;
        let mut out = Vec::new();
        for row in &rows {
            let decoded = crate::executor::decode_row(row).map_err(ServiceError::internal)?;
            out.push(Value::Object(decoded));
        }
        Ok(out)
    }
}

/// make_entity_service — the composition factory mirror. entity + meta are
/// mandatory construction facts — without them the search scope and sortable
/// universe cannot derive.
pub fn make_entity_service<'a>(
    client: &'a tokio_postgres::Client,
    entity: &'static EntityMeta,
    meta: Value,
    actor_supplier: impl Fn() -> String + Send + Sync + 'static,
    display: Option<&str>,
) -> ServiceResult<EntityService<'a>> {
    if meta.as_object().is_none() {
        return Err(ServiceError::validation(format!(
            "make_entity_service requires `meta` for {} — without it, the search scope cannot be derived.",
            entity.entity_class
        )));
    }
    EntityService::new(client, entity, meta, actor_supplier, display)
}

// ─── write plane — RS-P2 pilot surface ─────────────────────────────────────
//
// The service-level write orchestration, mirror of the reference
// entity-service add/update/delete thin layer over the executor: the
// executor owns the SQL truth (conformance-measured in the write-path
// surface), the service owns the translation from the wire vocabulary
// (uuids/versions in the DTO shape) into the executor payload, and the DTO
// shaping of the returned row. FLE/cache/event decorations are pilot-scope
// excluded — entities carrying no secured columns never consult custody,
// and the events port arrives with the events wave.

fn payload_object(entity: &Value, op: &str) -> ServiceResult<OrderedObject> {
    let Some(obj) = entity.as_object() else {
        return Err(ServiceError::validation(format!(
            "{op}: entity payload must be an object"
        )));
    };
    let mut out = OrderedObject::new();
    for (k, v) in obj.iter() {
        out.insert(k.to_string(), v.clone());
    }
    Ok(out)
}

fn shape_row_dto(row: &OrderedObject) -> Value {
    let mut out = OrderedObject::new();
    for (k, v) in row.iter() {
        out.insert(k.to_string(), to_dto_value(v));
    }
    Value::Object(out)
}

fn dal_to_service(err: crate::executor::DalError) -> ServiceError {
    // typed dal errors keep their stable code — the wire error contract
    // survives the translation verbatim; bare pg errors degrade to internal.
    let js_name: &'static str = match err.js_name {
        Some("ValidationErrorDal") | Some("ValidationError") | Some("MissingVersionErrorDal") => {
            "ValidationError"
        }
        Some("NotFoundErrorDal") | Some("NotFoundError") | Some("RecordVanishedErrorDal") => {
            "NotFoundError"
        }
        // FLE typed errors propagate with their class name verbatim — the
        // reference never rewraps them: FleKeyDestroyedError reaching the
        // wire IS the erasure contract surface (write-after-erasure), never
        // a degraded ServiceError.
        Some(
            name @ ("FleKeyDestroyedError"
            | "FleCustodyNotConfiguredError"
            | "FleSubjectRequiredError"
            | "FleCustodyUnsealedError"
            | "KmsOperationError"
            | "WrappedBlobFormatError"
            | "FieldIntegrityViolationError"
            | "FieldCiphertextFormatError"),
        ) => name,
        Some(_) => "ServiceError",
        None => "ServiceError",
    };
    let code: &'static str = match err.code {
        Some("VALIDATION") | Some("ERR02") => "VALIDATION",
        Some("ERR03") => "NOT_FOUND",
        Some(other) => other,
        None if js_name == "ValidationError" => "VALIDATION",
        None if js_name == "NotFoundError" => "NOT_FOUND",
        None => "INTERNAL",
    };
    ServiceError {
        js_name,
        code,
        message: err.message,
        detail: err.detail,
    }
}

impl<'a> EntityService<'a> {
    /// create — entity DTO object in, inserted row DTO out. The executor
    /// validates unknown columns, enforces uniqueness with the typed
    /// conflict raise and stamps the audit family — the service never
    /// restates any of it.
    pub async fn create(&self, entity: &Value) -> ServiceResult<Value> {
        let payload = payload_object(entity, "create")?;
        let wmeta = crate::executor::write_meta_from_entity(self.entity);
        let actor = (self.actor_supplier)();
        let row = crate::executor::execute_add(
            self.client,
            &wmeta,
            &payload,
            &actor,
            self.fle_custody.as_deref(),
        )
        .await
        .map_err(dal_to_service)?;
        if self.event_port.is_some() {
            let uuid_value = row
                .get("uuid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let after = self.event_snapshot(&wmeta, &uuid_value).await;
            self.emit_write_event("create", &uuid_value, &actor, None, after)
                .await;
        }
        Ok(shape_row_dto(&row))
    }

    /// update — the uuid rides the route, the version rides the payload
    /// (optimistic-concurrency contract of the reference: the client echoes
    /// the version it read). The payload object is the entity DTO with the
    /// route uuid forced in — a payload-supplied mismatched uuid never
    /// overrides the route identity.
    pub async fn update(&self, uuid: &str, entity: &Value) -> ServiceResult<Value> {
        let mut payload = payload_object(entity, "update")?;
        payload.insert("uuid", Value::string(uuid));
        let wmeta = crate::executor::write_meta_from_entity(self.entity);
        let emits = self.event_port.is_some();
        let before = if emits {
            self.event_snapshot(&wmeta, uuid).await
        } else {
            None
        };
        let actor = (self.actor_supplier)();
        let row = crate::executor::execute_update(
            self.client,
            &wmeta,
            &payload,
            &actor,
            self.fle_custody.as_deref(),
        )
        .await
        .map_err(dal_to_service)?;
        if emits {
            let after = self.event_snapshot(&wmeta, uuid).await;
            self.emit_write_event("update", uuid, &actor, before, after)
                .await;
        }
        Ok(shape_row_dto(&row))
    }

    /// delete — soft-write by construction (the entity carries the
    /// deletable family): deleted_at/deleted_by stamped, row physically
    /// present, query planes filter it out. Version is the optimistic
    /// guard exactly like update.
    pub async fn delete(&self, uuid: &str, version: i64) -> ServiceResult<Value> {
        let mut payload = OrderedObject::new();
        payload.insert("uuid", Value::string(uuid));
        payload.insert("version", Value::Number(version as f64));
        let wmeta = crate::executor::write_meta_from_entity(self.entity);
        let emits = self.event_port.is_some();
        let before = if emits {
            self.event_snapshot(&wmeta, uuid).await
        } else {
            None
        };
        let actor = (self.actor_supplier)();
        let row = crate::executor::execute_delete(self.client, &wmeta, &payload, &actor)
            .await
            .map_err(dal_to_service)?;
        if emits {
            let after = self.event_snapshot(&wmeta, uuid).await;
            self.emit_write_event("delete", uuid, &actor, before, after)
                .await;
        }
        Ok(shape_row_dto(&row))
    }

    /// `checkExists` — wire-shaped unique probe backing the derived
    /// `GET check-exists` route: conditions arrive as list filters
    /// (`{field, op, value}` — already group-validated upstream by the sdk
    /// route), translate through the SAME list-filter machinery and probe
    /// `SELECT EXISTS` alive-by-default. Never a count, never a row.
    /// Mirror of entity-service.ts checkExists — plaintext perimeter only:
    /// the rust lane carries no secured columns yet, so the RAM-index
    /// branch of the reference has no operand here (scope note, never
    /// silent absence: the first secured column landing in the lane must
    /// extend this probe, not rediscover it).
    /// audit — the paged read of the entity audit trail, mirror of the
    /// reference findAuditPage (audit-query.ts): newest first, the
    /// unconditional LEFT JOIN to public.user_profiles yields
    /// changed_by_display_name (COALESCE onto the raw actor on join miss)
    /// and changed_by_idp_code. The join matches on text equality — the
    /// actor column carries non-uuid writers (system, migration-*) for whom
    /// a uuid cast would error the whole read.
    pub async fn audit(&self, uuid: &str, page: i64, limit: i64) -> ServiceResult<Value> {
        let wmeta = crate::executor::write_meta_from_entity(self.entity);
        let table = format!("\"{}\".\"{}_audit\"", wmeta.schema, wmeta.table);
        // typed uuid param — PG infers the parameter type from the comparison
        // and a bare &str fails serialization (same driver lesson as the
        // actor-name lookup)
        let entity_uuid = uuid::Uuid::parse_str(uuid)
            .map_err(|_| ServiceError::validation(format!("audit: malformed uuid '{uuid}'")))?;
        let total_row = self
            .client
            .query_one(
                &format!("SELECT COUNT(*)::int8 AS total FROM {table} WHERE entity_uuid = $1"),
                &[&entity_uuid],
            )
            .await
            .map_err(|e| ServiceError::internal(format!("audit count: {e}")))?;
        let total: i64 = total_row.get(0);
        let offset = (page.max(1) - 1) * limit;
        let rows = self
            .client
            .query(
                &format!(
                    "SELECT a.uuid, a.entity_uuid, a.action, a.changed_at, a.changed_by,                      a.changed_by_name, a.version, a.delta,                      COALESCE(up.display_name, a.changed_by) AS changed_by_display_name,                      up.idp_code AS changed_by_idp_code                      FROM {table} a                      LEFT JOIN public.user_profiles up ON up.uuid::text = a.changed_by AND up.deleted_at IS NULL                      WHERE a.entity_uuid = $1                      ORDER BY a.changed_at DESC                      LIMIT $2 OFFSET $3"
                ),
                &[&entity_uuid, &limit, &offset],
            )
            .await
            .map_err(|e| ServiceError::internal(format!("audit read: {e}")))?;
        let mut data = Vec::new();
        for row in &rows {
            let decoded = crate::executor::decode_row(row)
                .map_err(|e| ServiceError::internal(format!("audit decode: {e}")))?;
            data.push(Value::Object(decoded));
        }
        let mut pagination = primebrick_core::OrderedObject::new();
        pagination.insert("page", Value::bigint(page));
        pagination.insert("limit", Value::bigint(limit));
        pagination.insert("total", Value::bigint(total));
        pagination.insert("hasMore", Value::Bool(page * limit < total));
        let mut out = primebrick_core::OrderedObject::new();
        out.insert("data", Value::Array(data));
        out.insert("pagination", Value::Object(pagination));
        Ok(Value::Object(out))
    }

    pub async fn check_exists(&self, conditions: &Value) -> ServiceResult<Value> {
        let conds = match conditions {
            Value::Array(arr) if !arr.is_empty() => arr.clone(),
            _ => {
                return Err(ServiceError::validation(
                    "checkExists requires at least one filter condition — the upstream route validates group membership".to_string(),
                ))
            }
        };
        let mut filters: Vec<FilterExpr> = Vec::new();
        if let Some(translated) = self.translate_filters(&conds, "AND")? {
            filters.extend(translated);
        }
        if filters.is_empty() {
            return Err(ServiceError::validation(
                "checkExists requires at least one filter condition — the upstream route validates group membership".to_string(),
            ));
        }
        let has_deleted_at = self
            .entity
            .columns
            .iter()
            .any(|c| matches!(c.deletable, Some("deleted_at")));
        let base_ref = self.entity_qualified();
        let pg_type_of = |key: &str| self.pg_type_of(key);
        let mut w = ParamWriter::new();
        let where_parts = render_where(
            &filters,
            "EXCLUDED",
            has_deleted_at,
            &mut w,
            &pg_type_of,
            &base_ref,
        )
        .map_err(ServiceError::internal)?;
        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            let multi = where_parts.len() > 1;
            let clauses: Vec<String> = where_parts
                .iter()
                .map(|c| if multi { format!("({c})") } else { c.clone() })
                .collect();
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let sql = format!("SELECT EXISTS(SELECT 1 FROM {base_ref}{where_sql}) AS \"exists\"");
        let rows = self.run_select(&sql, &w.params).await?;
        let exists = rows
            .first()
            .and_then(Value::as_object)
            .and_then(|o| o.get("exists"))
            .is_some_and(|v| matches!(v, Value::Bool(true)));
        Ok(Value::Bool(exists))
    }
}
