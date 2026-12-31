//! Entity-events emission — the governed write path's event vocabulary.
//!
//! Faithful port of `primebrick-dal-py/src/primebrick_dal/entity_events.py`
//! (contract truth measured in golden/events/vectors.json, never assumed):
//!
//! - one event per affected row, emitted AFTER the write succeeds; a write
//!   that throws emits NOTHING (zero-event cases are contractual);
//! - create: before=None, after=full row (surrogate id INCLUDED — the event
//!   is the internal row truth, unlike the caller-facing projection that
//!   drops it), delta = every column as `{new: v}` (no `old` key at all);
//! - update/delete/restore: before/after both present, delta = exactly the
//!   fields whose values differ, shaped `{old, new}`;
//! - envelope schema 3; `version` present on auditable entities;
//!   `emitted_by` is the write actor; the port stamps service+subject (the
//!   repo layer knows neither);
//! - fire-and-forget: an emission failure NEVER fails the write.
//!
//! The emission port is construction-injected — the direct executor path
//! emits nothing, mirroring the reference where raw `dal.add` without a
//! bound port is eventless by construction.

use std::future::Future;
use std::pin::Pin;

use primebrick_core::{OrderedObject, Value};

use crate::executor::{
    DalError, WriteEntityMeta, decode_row, execute_add, execute_delete, execute_restore,
    execute_update,
};

pub const EVENT_SCHEMA_VERSION: i64 = 3;

/// The emission contract the service depends on — the port implementation
/// lives in the sdk layer (NATS), never here. Boxed-future trait method:
/// async-fn-in-trait is not dyn-compatible, and no extra crate is admitted
/// for what one type annotation solves.
pub trait EntityEventPort {
    fn emit<'a>(
        &'a self,
        draft: &'a Value,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;
}

/// ISO-8601 UTC with millisecond precision — the envelope stamp shape,
/// client clock (the emitted_at stamp is volatile BY CONTRACT, normalized
/// testee-side in capture projections).
fn utc_now_iso_millis() -> String {
    primebrick_core::instant_iso_millis(&time::OffsetDateTime::now_utc())
}

/// Row values cross the wire as ext-json — driver-rich values must arrive
/// at their wire shape BEFORE sealing, mirroring the reference `_wire_normalize`:
/// instants serialize as ISO-8601 Z milliseconds plain strings; uuids are
/// already strings in the decode plane; everything else passes through.
pub fn wire_normalize(value: &Value) -> Value {
    match value {
        Value::Instant(t) => Value::string(primebrick_core::instant_iso_millis(t)),
        Value::Object(entries) => {
            let mut out = OrderedObject::new();
            for (k, v) in entries.iter() {
                out.insert(k, wire_normalize(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(wire_normalize).collect()),
        other => other.clone(),
    }
}

/// Every column `{new: v}` — no `old` key, ever (contract shape).
pub(crate) fn create_delta(after: &OrderedObject) -> OrderedObject {
    let mut delta = OrderedObject::new();
    for (k, v) in after.iter() {
        let mut cell = OrderedObject::new();
        cell.insert("new", wire_normalize(v));
        delta.insert(k, Value::Object(cell));
    }
    delta
}

/// Exactly the fields whose values differ, `{old, new}` — audit-stamp
/// fields included when they changed (they always do on a write).
pub(crate) fn diff_delta(before: &OrderedObject, after: &OrderedObject) -> OrderedObject {
    let mut delta = OrderedObject::new();
    for (key, new) in after.iter() {
        let old = before.get(key).cloned().unwrap_or(Value::Null);
        if old != *new {
            let mut cell = OrderedObject::new();
            cell.insert("old", wire_normalize(&old));
            cell.insert("new", wire_normalize(new));
            delta.insert(key, Value::Object(cell));
        }
    }
    delta
}

pub(crate) fn object_value(obj: OrderedObject) -> Value {
    Value::Object(obj)
}

/// The event MINUS service/subject — the port stamps both. Key insertion
/// order is wire-contractual (the golden serializes it): schema, entity,
/// action, uuid, version?, emitted_by, emitted_at — the port appends
/// service+subject after these.
/// The scalar event parts — grouped because the reference passes them as
/// kwargs; Rust clippy caps free functions at 7 arguments and the group is
/// semantically coherent (everything the EVENT carries minus the stamps).
pub(crate) struct DraftEvent<'a> {
    pub action: &'a str,
    pub entity: &'a str,
    pub uuid_value: &'a str,
    pub actor: &'a str,
    pub version: Option<&'a Value>,
}

pub(crate) fn build_draft(evt: DraftEvent, before: Value, after: Value, delta: Value) -> Value {
    let mut event = OrderedObject::new();
    event.insert("schema", Value::bigint(EVENT_SCHEMA_VERSION));
    event.insert("entity", Value::string(evt.entity));
    event.insert("action", Value::string(evt.action));
    event.insert("uuid", Value::string(evt.uuid_value));
    if let Some(v) = evt.version {
        event.insert("version", v.clone());
    }
    event.insert("emitted_by", Value::string(evt.actor));
    event.insert("emitted_at", Value::string(utc_now_iso_millis()));

    let mut entity_diff = OrderedObject::new();
    entity_diff.insert("before", before);
    entity_diff.insert("after", after);
    entity_diff.insert("delta", delta);

    let mut draft = OrderedObject::new();
    draft.insert("event", object_value(event));
    draft.insert("entity_diff", object_value(entity_diff));
    object_value(draft)
}

/// The full internal row — surrogate id included — by uuid, in physical
/// select order. Free-standing exposure of the parallel type's method for
/// the integrated write path (RS-W60) — one anatomy, two consumers.
pub(crate) async fn fetch_internal_row(
    conn: &tokio_postgres::Client,
    qualified: &str,
    uuid_value: &str,
) -> Result<Option<OrderedObject>, DalError> {
    let sql = format!("SELECT * FROM {qualified} WHERE uuid = $1");
    let uuid = uuid::Uuid::parse_str(uuid_value).map_err(|_| DalError {
        detail: None,
        message: format!("fetch_internal_row: invalid uuid {uuid_value}"),
        code: None,
        js_name: Some("Error"),
    })?;
    let row = conn.query_opt(&sql, &[&uuid]).await.map_err(|e| DalError {
        detail: None,
        message: crate::migrations::engine::bare_server_message(&e),
        code: None,
        js_name: Some("Error"),
    })?;
    match row {
        Some(r) => decode_row(&r).map(Some).map_err(|message| DalError {
            detail: None,
            message,
            code: None,
            js_name: Some("Error"),
        }),
        None => Ok(None),
    }
}

/// CREATE snapshots carry entity-declaration order with the surrogate id
/// LAST — free-standing exposure for the integrated write path (RS-W60).
pub(crate) fn create_ordered_snapshot(
    columns: &[crate::executor::WriteColumn],
    row: Option<OrderedObject>,
) -> Option<OrderedObject> {
    let row = row?;
    let mut out = OrderedObject::new();
    for c in columns.iter().filter(|c| c.role != Some("id")) {
        if let Some(v) = row.get(&c.name) {
            out.insert(&c.name, v.clone());
        }
    }
    for c in columns.iter().filter(|c| c.role == Some("id")) {
        if let Some(v) = row.get(&c.name) {
            out.insert(&c.name, v.clone());
        }
    }
    Some(out)
}

/// The governed write path: executor write + by-construction event
/// emission. Mirrors the reference layering — the raw executor emits
/// nothing; events exist only through this service with a bound port.
pub struct EntityService<'a> {
    conn: &'a tokio_postgres::Client,
    meta: &'a WriteEntityMeta,
    /// actor supplier — mirror of the python reference `entity_events.py:148-152`
    /// (callable-or-value `_actor_source` resolved per call): the port dropped
    /// the semantics at birth (RS-W60 repair). Resolution happens at write time,
    /// never frozen at construction.
    actor_supplier: Box<dyn Fn() -> String + Send + Sync>,
    /// FLE custody port — the emission-capable layer is exactly where the
    /// reference threads it: writes seal through it, oblivion events ride
    /// the same wrapper. None = entity never declares secured columns.
    pub fle_custody: Option<&'a dyn crate::field_write_path::FieldKeyCustody>,
    event_port: Option<&'a dyn EntityEventPort>,
    entity_api_name: String,
}

impl<'a> EntityService<'a> {
    pub fn new(
        conn: &'a tokio_postgres::Client,
        meta: &'a WriteEntityMeta,
        actor_supplier: impl Fn() -> String + Send + Sync + 'static,
        event_port: Option<&'a dyn EntityEventPort>,
        entity_api_name: &str,
    ) -> Self {
        Self {
            conn,
            meta,
            actor_supplier: Box::new(actor_supplier),
            event_port,
            entity_api_name: entity_api_name.to_string(),
            fle_custody: None,
        }
    }

    /// Chainable custody injection — mirror of the reference kwarg default
    /// None: entities without secured columns never pay nor name it.
    pub fn with_fle_custody(
        mut self,
        custody: Option<&'a dyn crate::field_write_path::FieldKeyCustody>,
    ) -> Self {
        self.fle_custody = custody;
        self
    }

    /// The full internal row — surrogate id included — by uuid, in physical
    /// select order (the update/delete/restore snapshots travel in this
    /// order by contract).
    async fn fetch_full_row(&self, uuid_value: &str) -> Result<Option<OrderedObject>, DalError> {
        let sql = format!("SELECT * FROM {} WHERE uuid = $1", self.meta.qualified());
        let uuid = uuid::Uuid::parse_str(uuid_value).map_err(|_| DalError {
            detail: None,
            message: format!("fetch_full_row: invalid uuid {uuid_value}"),
            code: None,
            js_name: Some("Error"),
        })?;
        let row = self
            .conn
            .query_opt(&sql, &[&uuid])
            .await
            .map_err(|e| DalError {
                detail: None,
                message: crate::migrations::engine::bare_server_message(&e),
                code: None,
                js_name: Some("Error"),
            })?;
        match row {
            Some(r) => decode_row(&r).map(Some).map_err(|message| DalError {
                detail: None,
                message,
                code: None,
                js_name: Some("Error"),
            }),
            None => Ok(None),
        }
    }

    /// CREATE snapshots carry entity-declaration order with the surrogate
    /// id LAST — the insert-returning construction order in the reference,
    /// measured in golden/events (every other action uses physical order).
    fn create_order(&self, row: Option<OrderedObject>) -> Option<OrderedObject> {
        let row = row?;
        let mut out = OrderedObject::new();
        for c in self.meta.columns.iter().filter(|c| c.role != Some("id")) {
            if let Some(v) = row.get(&c.name) {
                out.insert(&c.name, v.clone());
            }
        }
        for c in self.meta.columns.iter().filter(|c| c.role == Some("id")) {
            if let Some(v) = row.get(&c.name) {
                out.insert(&c.name, v.clone());
            }
        }
        Some(out)
    }

    async fn emit(&self, action: &str, draft: &Value) {
        // RS-H6 item 1 — the authoring-level emission gate, mirror of the
        // reference deferred-transaction.ts:950 (`entityEventsEnabled(
        // op.meta.events, action)`): `events = false` silences every write,
        // `events_except` silences the listed actions, absent = emitting.
        if !crate::meta::events_enabled(&self.meta.events, action) {
            return;
        }
        if let Some(port) = self.event_port {
            // fire-and-forget — an emission failure NEVER fails the write;
            // the diagnostic surfaces on stderr exactly like the reference.
            if let Err(exc) = port.emit(draft).await {
                eprintln!("event emission failed (isolated, write unaffected): {exc}");
            }
        }
    }

    fn version_of(row: &Option<OrderedObject>) -> Option<Value> {
        row.as_ref().and_then(|r| r.get("version")).cloned()
    }

    pub async fn create(&self, payload: &OrderedObject) -> Result<OrderedObject, DalError> {
        let actor = (self.actor_supplier)();
        let result = execute_add(self.conn, self.meta, payload, &actor, self.fle_custody).await?;
        let uuid_value = result
            .get("uuid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let after = self.create_order(self.fetch_full_row(&uuid_value).await?);
        let after_norm = after.clone().map(|r| {
            let mut out = OrderedObject::new();
            for (k, v) in r.iter() {
                out.insert(k, wire_normalize(v));
            }
            out
        });
        let version = Self::version_of(&after);
        let delta = after.as_ref().map(create_delta).unwrap_or_default();
        let draft = build_draft(
            DraftEvent {
                action: "create",
                entity: &self.entity_api_name,
                uuid_value: &uuid_value,
                actor: &actor,
                version: version.as_ref(),
            },
            Value::Null,
            after_norm.map(object_value).unwrap_or(Value::Null),
            object_value(delta),
        );
        self.emit("create", &draft).await;
        Ok(result)
    }

    pub async fn update(
        &self,
        uuid_value: &str,
        payload: &OrderedObject,
    ) -> Result<OrderedObject, DalError> {
        let before = self.fetch_full_row(uuid_value).await?;
        let mut full_payload = payload.clone();
        full_payload.insert("uuid", Value::string(uuid_value));
        let result = execute_update(
            self.conn,
            self.meta,
            &full_payload,
            &(self.actor_supplier)(),
            self.fle_custody,
        )
        .await?;
        let after = self.fetch_full_row(uuid_value).await?;
        let draft = self.build_change_draft("update", uuid_value, &before, &after);
        self.emit("update", &draft).await;
        Ok(result)
    }

    pub async fn delete(
        &self,
        uuid_value: &str,
        version: Option<&Value>,
    ) -> Result<OrderedObject, DalError> {
        let before = self.fetch_full_row(uuid_value).await?;
        let mut payload = OrderedObject::new();
        payload.insert("uuid", Value::string(uuid_value));
        if let Some(v) = version {
            payload.insert("version", v.clone());
        }
        let result =
            execute_delete(self.conn, self.meta, &payload, &(self.actor_supplier)()).await?;
        let after = self.fetch_full_row(uuid_value).await?;
        let draft = self.build_change_draft("delete", uuid_value, &before, &after);
        self.emit("delete", &draft).await;
        Ok(result)
    }

    pub async fn restore(
        &self,
        uuid_value: &str,
        version: Option<&Value>,
    ) -> Result<OrderedObject, DalError> {
        let before = self.fetch_full_row(uuid_value).await?;
        let mut payload = OrderedObject::new();
        payload.insert("uuid", Value::string(uuid_value));
        if let Some(v) = version {
            payload.insert("version", v.clone());
        }
        let result =
            execute_restore(self.conn, self.meta, &payload, &(self.actor_supplier)()).await?;
        let after = self.fetch_full_row(uuid_value).await?;
        let draft = self.build_change_draft("restore", uuid_value, &before, &after);
        self.emit("restore", &draft).await;
        Ok(result)
    }

    fn build_change_draft(
        &self,
        action: &str,
        uuid_value: &str,
        before: &Option<OrderedObject>,
        after: &Option<OrderedObject>,
    ) -> Value {
        let norm = |row: &Option<OrderedObject>| -> Value {
            match row {
                Some(r) => {
                    let mut out = OrderedObject::new();
                    for (k, v) in r.iter() {
                        out.insert(k, wire_normalize(v));
                    }
                    object_value(out)
                }
                None => Value::Null,
            }
        };
        let empty = OrderedObject::new();
        let delta = diff_delta(
            before.as_ref().unwrap_or(&empty),
            after.as_ref().unwrap_or(&empty),
        );
        let version = Self::version_of(after);
        build_draft(
            DraftEvent {
                action,
                entity: &self.entity_api_name,
                uuid_value,
                actor: &(self.actor_supplier)(),
                version: version.as_ref(),
            },
            norm(before),
            norm(after),
            object_value(delta),
        )
    }
}
