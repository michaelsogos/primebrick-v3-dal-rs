//! RS-H6 batch A — the authoring-surface spec, end-user shaped.
//!
//! What the spec measures (the END-USER result, never the mechanism):
//! a brick author writes the declaration in the macro vocabulary and the
//! platform behaves per the TS reference contract —
//!
//!   item 1 (events): `#[entity(events = false)]` silences every domain
//!     event on the governed write path; `events_except` silences only the
//!     listed write actions; absent = emitting (the default by design).
//!     Reference: primebrick-dal-v3 entity-decorators.ts:575-600,
//!     entity/events.ts:123,186-193, dal/deferred-transaction.ts:949-950.
//!   item 7 (clonable): `#[entity(clonable)]` injects the immutable
//!     clone-audit triple cloned_from/cloned_at/cloned_by — the capability
//!     mixin form of the reference (entity-base.ts:82-96).
//!   item 4 (depends_on): `#[column(depends_on = "<sibling>")]` on a ref
//!     field carries the cascade edge into the SERVED meta — the same wire
//!     truth the TS fragment-authored form produces (golden case 17
//!     merge/ref-depends-on-preserved measures the byte shape).
//!
//! RED expectation at authoring time: `events`/`clonable` are unknown
//! entity arguments and `depends_on` an unknown column argument — the
//! compile error IS the honest measurement of the gap.
//!
//! The runtime proofs are fail-closed against a live PostgreSQL (the
//! decimal-lane convention): `PBD_PG_CONNECTION` missing means FAIL with
//! instructions, never a silent skip. Documented oracle shape: the
//! dev-stack spec-env fixture (RS-W71 doctrine — `dev-stack start
//! spec-env`, never a manual container).

use std::sync::{Arc, Mutex};

use primebrick_core::{OrderedObject, Value, ext_json_parse};
use primebrick_dal_pg::entity;
use primebrick_dal_pg::entity_events::{EntityEventPort, EntityService};
use primebrick_dal_pg::executor::write_meta_from_entity;
use primebrick_dal_pg::meta::PrimebrickEntity;
use primebrick_dal_pg::meta_merge::with_column_constraints;

/// spec-local object access — `Value` carries no `.get`; the object view is
/// the canonical path (ext_json.rs:178).
fn obj_get<'v>(v: &'v Value, key: &str) -> Option<&'v Value> {
    v.as_object().and_then(|o| o.get(key))
}

// ── item 1: events vocabulary — the author-facing declaration ────────────

#[allow(dead_code)]
#[entity(table = "h6_spec_events_off", auditable, events = false)]
struct EventsOffEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub name: String,
}

#[allow(dead_code)]
#[entity(
    table = "h6_spec_events_except",
    auditable,
    events_except = "create,delete"
)]
struct EventsExceptEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub name: String,
}

#[allow(dead_code)]
#[entity(table = "h6_spec_events_default", auditable)]
struct EventsDefaultEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub name: String,
}

// ── item 7: clonable capability injection ────────────────────────────────

#[allow(dead_code)]
#[entity(table = "h6_spec_clonable", clonable)]
struct ClonableEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub name: String,
}

// ── item 4: depends_on cascade authoring ─────────────────────────────────

#[allow(dead_code)]
#[entity(table = "h6_spec_dependent")]
struct DependentEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[ref_entity("customer")]
    #[column(pg_type = "uuid", nullable = false)]
    pub customer_uuid: String,
    #[ref_entity("local_address")]
    #[column(pg_type = "uuid", nullable = true, depends_on = "customer_uuid")]
    pub local_address_uuid: Option<String>,
}

// ════════════════════════════════════════════════════════════════════════
// Static meta-shape proofs — the compile-time surface end result.
// ════════════════════════════════════════════════════════════════════════

#[test]
fn events_false_resolves_silenced_meta() {
    assert!(
        matches!(
            EventsOffEntity::META.events,
            primebrick_dal_pg::meta::EventsMeta::Silenced
        ),
        "events = false must resolve the Silenced meta — the emission gate reads this fact"
    );
}

#[test]
fn events_except_resolves_except_meta_with_the_listed_actions() {
    match EventsExceptEntity::META.events {
        primebrick_dal_pg::meta::EventsMeta::Except(actions) => {
            assert_eq!(
                actions,
                &["create", "delete"],
                "the except list travels verbatim, declaration order"
            );
        }
        other => panic!("events_except must resolve Except([create, delete]) — got {other:?}"),
    }
}

#[test]
fn events_absent_resolves_emitting_default() {
    assert!(
        matches!(
            EventsDefaultEntity::META.events,
            primebrick_dal_pg::meta::EventsMeta::Emitting
        ),
        "absent = emitting — the default by design (entity-decorators.ts:372-375)"
    );
}

#[test]
fn clonable_injects_the_clone_audit_triple() {
    let meta = &ClonableEntity::META;
    let col = |name: &str| {
        meta.columns
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("clonable must inject the {name} column"))
    };
    let cloned_from = col("cloned_from");
    assert_eq!(
        cloned_from.pg_type, "uuid",
        "cloned_from is the self-ref uuid"
    );
    assert!(
        cloned_from.nullable,
        "cloned_from is nullable (null on original rows)"
    );
    assert_eq!(
        cloned_from.clone_facet,
        Some("CLONED_FROM"),
        "the clone facet type travels (CloneFieldType.CLONED_FROM)"
    );
    let cloned_at = col("cloned_at");
    assert_eq!(
        cloned_at.pg_type, "timestamptz",
        "cloned_at is the clone instant"
    );
    assert!(cloned_at.nullable, "cloned_at is nullable");
    assert_eq!(cloned_at.clone_facet, Some("CLONED_AT"));
    let cloned_by = col("cloned_by");
    assert_eq!(cloned_by.pg_type, "text", "cloned_by is the clone actor");
    assert!(cloned_by.nullable, "cloned_by is nullable");
    assert_eq!(cloned_by.clone_facet, Some("CLONED_BY"));
    assert_eq!(
        cloned_by.ref_entity,
        Some("user_profile"),
        "cloned_by references user_profile exactly like the audit actors"
    );
    // the struct itself carries the fields — the author can read/write them
    let probe = ClonableEntity {
        uuid: String::new(),
        name: String::new(),
        cloned_from: None,
        cloned_at: None,
        cloned_by: None,
    };
    let _ = (&probe.cloned_from, &probe.cloned_at, &probe.cloned_by);
    // the entity-level fact derives for the duplicate-router consumer —
    // const-evaluated: the proof is compile-time enforcement, not a runtime check
    const {
        assert!(
            ClonableEntity::META.clonable,
            "the clonable fact must be derivable from META — no manual wiring"
        );
    }
}

#[test]
fn depends_on_lands_in_the_served_meta_column() {
    // the end-user truth: the SERVED meta (post-merge) carries the cascade
    // edge on the dependent column — byte-shape measured by golden case 17.
    let fragment_json = r#"{
      "entity": "dependent",
      "display_field": "customer_uuid",
      "columns": [
        {"key": "customer_uuid", "label_key": "x.customer", "type": "ref", "order": 10},
        {"key": "local_address_uuid", "label_key": "x.address", "type": "ref", "order": 20}
      ]
    }"#;
    let fragment = ext_json_parse(fragment_json)
        .expect("the spec fragment is literal-authored — parse failure is a spec bug");
    let served = with_column_constraints(&fragment, &DependentEntity::META)
        .expect("the merge of a well-formed fragment is infallible");
    let columns = obj_get(&served, "columns")
        .and_then(|c| c.as_array())
        .expect("served meta carries the columns array");
    let dependent = columns
        .iter()
        .find(|c| obj_get(c, "key").and_then(|k| k.as_str()) == Some("local_address_uuid"))
        .expect("the dependent column is served");
    let edge = obj_get(dependent, "depends_on").unwrap_or_else(|| {
        panic!("depends_on must reach the SERVED meta — the FE cascade reads it")
    });
    assert_eq!(
        obj_get(edge, "field").and_then(|f| f.as_str()),
        Some("customer_uuid"),
        "the cascade edge names the physical sibling pivot (column-constraints.ts:519-540)"
    );
}

// ── item 2: foreign_key authoring — the DDL-bound physical constraint ────

#[allow(dead_code)]
#[entity(table = "h6_spec_fk_target")]
struct FkTargetEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub label: String,
}

#[allow(dead_code)]
#[entity(table = "h6_spec_fk_holder")]
struct FkHolderEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[foreign_key(target = "h6_spec_fk_target")]
    #[column(pg_type = "uuid", nullable = false)]
    pub target_uuid: String,
    #[foreign_key(
        target = "h6_spec_fk_target",
        on_delete = "cascade",
        on_update = "cascade",
        name = "custom_fk_name"
    )]
    #[column(pg_type = "uuid", nullable = true)]
    pub optional_target_uuid: Option<String>,
}

// ── item 3: cached/cache_key authoring — zero-wiring cache facts ─────────

#[allow(dead_code)]
#[entity(table = "h6_spec_cached", cached = 300000)]
struct CachedEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[cache_key]
    #[column(nullable = false)]
    pub code: String,
}

// ════════════════════════════════════════════════════════════════════════
// Batch B static meta-shape proofs
// ════════════════════════════════════════════════════════════════════════

#[test]
fn foreign_key_minimal_form_resolves_platform_defaults() {
    let col = FkHolderEntity::META
        .columns
        .iter()
        .find(|c| c.name == "target_uuid")
        .expect("target_uuid column exists");
    let fk = col
        .foreign_key
        .expect("the foreign_key fact is carried in ColumnMeta");
    assert_eq!(
        fk.target, "h6_spec_fk_target",
        "target is the declared table"
    );
    assert!(
        fk.column.is_none()
            && fk.on_delete.is_none()
            && fk.on_update.is_none()
            && fk.name.is_none(),
        "the minimal form carries no options — defaults resolve at derivation, never at authoring"
    );
}

#[test]
fn foreign_key_full_form_carries_every_option() {
    let col = FkHolderEntity::META
        .columns
        .iter()
        .find(|c| c.name == "optional_target_uuid")
        .expect("optional_target_uuid column exists");
    let fk = col.foreign_key.expect("fk fact present");
    assert_eq!(fk.on_delete, Some("cascade"));
    assert_eq!(fk.on_update, Some("cascade"));
    assert_eq!(fk.name, Some("custom_fk_name"));
}

#[test]
fn foreign_keys_meta_derives_the_persistence_shape_with_ts_defaults() {
    // the contract: derivation FROM EntityMeta — no hand-written fragment.
    // TS resolution defaults (entity-decorators.ts:1593-1601): onDelete
    // restrict, onUpdate no_action, name <table>_<column>_fkey, refColumn
    // the target key — uuid by platform construction.
    let fks = primebrick_dal_pg::meta_derivation::foreign_keys_meta(&FkHolderEntity::META);
    assert_eq!(fks.len(), 2, "both declared fk columns derive");
    let minimal = fks
        .iter()
        .find(|f| obj_get(f, "column").and_then(|c| c.as_str()) == Some("target_uuid"))
        .expect("the minimal fk derives");
    assert_eq!(
        obj_get(minimal, "refTable").and_then(|v| v.as_str()),
        Some("h6_spec_fk_target")
    );
    assert_eq!(
        obj_get(minimal, "refColumn").and_then(|v| v.as_str()),
        Some("uuid"),
        "the referenced column defaults to the target key — uuid by platform construction"
    );
    assert_eq!(
        obj_get(minimal, "onDelete").and_then(|v| v.as_str()),
        Some("restrict"),
        "TS default onDelete restrict"
    );
    assert_eq!(
        obj_get(minimal, "onUpdate").and_then(|v| v.as_str()),
        Some("no_action"),
        "TS default onUpdate no_action"
    );
    assert_eq!(
        obj_get(minimal, "name").and_then(|v| v.as_str()),
        Some("h6_spec_fk_holder_target_uuid_fkey"),
        "TS default name <table>_<column>_fkey"
    );
    let custom = fks
        .iter()
        .find(|f| obj_get(f, "column").and_then(|c| c.as_str()) == Some("optional_target_uuid"))
        .expect("the custom fk derives");
    assert_eq!(
        obj_get(custom, "onDelete").and_then(|v| v.as_str()),
        Some("cascade")
    );
    assert_eq!(
        obj_get(custom, "name").and_then(|v| v.as_str()),
        Some("custom_fk_name"),
        "the authored name override wins over the pattern"
    );
}

#[test]
fn foreign_key_ddl_end_to_end_through_the_governed_pipeline() {
    // the end-user proof: the macro declaration flows through the SAME
    // pipeline the golden schema-ddl-generation measures — decl document
    // derived from the macro meta, never hand-written.
    let decl = primebrick_dal_pg::meta_derivation::entity_decl_document(&FkHolderEntity::META);
    let target_decl =
        primebrick_dal_pg::meta_derivation::entity_decl_document(&FkTargetEntity::META);
    let ddl = primebrick_dal_pg::schema_diff::emit_patch_from_decls(&[target_decl, decl])
        .expect("the governed pipeline compiles the derived decls into a patch");
    assert!(
        ddl.contains("CONSTRAINT \"h6_spec_fk_holder_target_uuid_fkey\" FOREIGN KEY (\"target_uuid\") REFERENCES \"public\".\"h6_spec_fk_target\" (\"uuid\") ON DELETE RESTRICT ON UPDATE NO ACTION"),
        "the minimal fk emits the golden-shape DDL byte — got:
{ddl}"
    );
    assert!(
        ddl.contains("CONSTRAINT \"custom_fk_name\" FOREIGN KEY (\"optional_target_uuid\") REFERENCES \"public\".\"h6_spec_fk_target\" (\"uuid\") ON DELETE CASCADE ON UPDATE CASCADE"),
        "the custom fk emits the authored actions — got:
{ddl}"
    );
}

#[test]
fn cached_entity_carries_the_ttl_fact() {
    let cache = CachedEntity::META
        .cache
        .expect("cached = <ms> lands the cache facet in EntityMeta");
    assert_eq!(
        cache.ttl_ms,
        Some(300_000),
        "the derivation reads the ttl fact, never manual wiring"
    );
    // entities without the facet carry None — the absent form is distinct
    // from the bare @Cached() no-expiry form
    assert!(
        FkHolderEntity::META.cache.is_none(),
        "absent cache facet is None — never confusable with bare @Cached()"
    );
}

#[test]
fn cache_key_marks_exactly_one_column() {
    let marked: Vec<_> = CachedEntity::META
        .columns
        .iter()
        .filter(|c| c.cache_key)
        .collect();
    assert_eq!(marked.len(), 1, "exactly one cache_key column");
    assert_eq!(marked[0].name, "code");
    // entities without the attribute carry zero marks — the absent form
    for c in FkHolderEntity::META.columns {
        assert!(!c.cache_key, "cache_key defaults false everywhere");
    }
}

// ── item 5: relation authoring — the directed parent→child edge entity ───

#[allow(dead_code)]
#[entity(
    table = "h6_spec_customer_link",
    relation(
        parent_field = "parent_uuid",
        child_field = "child_uuid",
        type_field = "type_uuid"
    )
)]
struct CustomerLinkEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[ref_entity("customer")]
    #[column(pg_type = "uuid", nullable = false)]
    pub parent_uuid: String,
    #[ref_entity("customer")]
    #[column(pg_type = "uuid", nullable = false)]
    pub child_uuid: String,
    #[ref_entity("link_type")]
    #[column(pg_type = "uuid", nullable = false)]
    pub type_uuid: String,
}

#[test]
fn relation_facet_lands_in_entity_meta() {
    let rel = CustomerLinkEntity::META
        .relation
        .expect("the relation facet is carried in EntityMeta");
    assert_eq!(rel.parent_field, "parent_uuid");
    assert_eq!(rel.child_field, "child_uuid");
    assert_eq!(rel.type_field, Some("type_uuid"));
    assert!(
        !rel.hierarchical,
        "hierarchical is opt-in — absent means false"
    );
}

#[test]
fn relation_ends_serve_immutable_through_the_merge() {
    // the end-user truth: the SERVED meta freezes the two ends — repointing
    // an edge is delete+create, and the FE reads the fact from the column.
    let fragment_json = r#"{
      "entity": "customer_link",
      "columns": [
        {"key": "parent_uuid", "label_key": "x.parent", "type": "ref", "order": 10},
        {"key": "child_uuid", "label_key": "x.child", "type": "ref", "order": 20},
        {"key": "type_uuid", "label_key": "x.type", "type": "ref", "order": 30}
      ]
    }"#;
    let fragment = ext_json_parse(fragment_json).expect("fragment parses");
    let served = with_column_constraints(&fragment, &CustomerLinkEntity::META)
        .expect("merge of a well-formed fragment");
    let columns = obj_get(&served, "columns")
        .and_then(|c| c.as_array())
        .expect("columns array");
    for end in ["parent_uuid", "child_uuid"] {
        let col = columns
            .iter()
            .find(|c| obj_get(c, "key").and_then(|k| k.as_str()) == Some(end))
            .unwrap_or_else(|| panic!("{end} is served"));
        assert_eq!(
            obj_get(col, "immutable").and_then(|v| v.as_bool()),
            Some(true),
            "{end} serves immutable — the class fact, never authored"
        );
    }
    // the type field is NOT an end — it stays mutable
    let type_col = columns
        .iter()
        .find(|c| obj_get(c, "key").and_then(|k| k.as_str()) == Some("type_uuid"))
        .expect("type_uuid served");
    assert!(
        obj_get(type_col, "immutable").is_none(),
        "type_field is not an end — no immutable derivation on it"
    );
}

#[test]
fn authored_immutable_on_a_relation_end_is_rejected_as_drift() {
    let fragment_json = r#"{
      "entity": "customer_link",
      "columns": [
        {"key": "parent_uuid", "label_key": "x.parent", "type": "ref", "order": 10, "immutable": true},
        {"key": "child_uuid", "label_key": "x.child", "type": "ref", "order": 20}
      ]
    }"#;
    let fragment = ext_json_parse(fragment_json).expect("fragment parses");
    let err = with_column_constraints(&fragment, &CustomerLinkEntity::META).expect_err(
        "authored immutable on a relation end must be rejected — the facet owns end mutability",
    );
    assert!(
        err.message.contains("owns end mutability"),
        "the drift error is the reference contract — got: {}",
        err.message
    );
}

#[test]
fn relation_pair_unique_index_derives_in_the_ddl_end_to_end() {
    // the end-user truth: the macro declaration flows through the governed
    // migration pipeline — the DDL carries the unordered-pair unique index
    // byte-exactly as the reference derives it (entity-decorators.ts:2218-2225).
    let decl = primebrick_dal_pg::meta_derivation::entity_decl_document(&CustomerLinkEntity::META);
    let ddl = primebrick_dal_pg::schema_diff::emit_patch_from_decls(&[decl])
        .expect("the pipeline compiles the derived decl");
    assert!(
        ddl.contains("h6_spec_customer_link_pair_uq"),
        "the pair index carries the <table>_pair_uq name — got:
{ddl}"
    );
    assert!(
        ddl.contains("LEAST(parent_uuid, child_uuid)"),
        "the LEAST expression key — got:
{ddl}"
    );
    assert!(
        ddl.contains("GREATEST(parent_uuid, child_uuid)"),
        "the GREATEST expression key — got:
{ddl}"
    );
    assert!(
        ddl.contains("UNIQUE"),
        "the index is a unique constraint — the atomic duplicate rejection"
    );
}

#[test]
fn relation_facet_value_is_the_sdk_consumer_byte() {
    // the SDK wiring proof: the facet the router spreads into the served
    // meta derives from the macro meta in one call — never hand-assembled.
    let facet = primebrick_dal_pg::meta_derivation::relation_facet_value(&CustomerLinkEntity::META)
        .expect("the facet derives");
    assert_eq!(
        obj_get(&facet, "parent_field").and_then(|v| v.as_str()),
        Some("parent_uuid")
    );
    assert_eq!(
        obj_get(&facet, "child_field").and_then(|v| v.as_str()),
        Some("child_uuid")
    );
    assert_eq!(
        obj_get(&facet, "type_field").and_then(|v| v.as_str()),
        Some("type_uuid")
    );
    // entities without the facet derive nothing — the conditional spread
    assert!(
        primebrick_dal_pg::meta_derivation::relation_facet_value(&FkHolderEntity::META).is_none(),
        "no facet — the router spread stays absent"
    );
}

// ════════════════════════════════════════════════════════════════════════
// Runtime emission proofs — the live-PG behavioral contract.
// ════════════════════════════════════════════════════════════════════════

const CONNECTION_ENV_VAR: &str = "PBD_PG_CONNECTION";

fn connection_string() -> String {
    std::env::var(CONNECTION_ENV_VAR).unwrap_or_else(|_| {
        panic!(
            "{CONNECTION_ENV_VAR} is not set — the emission harness requires a live PostgreSQL. \
             Governed shape (RS-W71): `dev-stack start spec-env` brings up the spec-decimal-pg \
             fixture; run inside the spec-decimal-net network with \
             {CONNECTION_ENV_VAR}=\"host=spec-decimal-pg user=postgres password=postgres dbname=postgres\"."
        )
    })
}

/// The recording port — every emission lands in the vec. The behavioral
/// proof counts what the governed write path actually emits.
struct RecordingPort {
    drafts: Arc<Mutex<Vec<Value>>>,
}

impl EntityEventPort for RecordingPort {
    fn emit<'a>(
        &'a self,
        draft: &'a Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, String>> + Send + 'a>> {
        let drafts = self.drafts.clone();
        Box::pin(async move {
            drafts.lock().expect("recording mutex").push(draft.clone());
            Ok(0)
        })
    }
}

/// One physical test table per entity — DDL mirroring exactly what the
/// macro-declared shape means (uuid key + text column, uuidv7 default).
async fn provision(client: &tokio_postgres::Client, table: &str) {
    client
        .batch_execute("SELECT pg_advisory_lock(60221042)")
        .await
        .expect("advisory lock for the pg_raise install");
    client
        .batch_execute(
            "CREATE OR REPLACE FUNCTION public.pg_raise(p_code text, p_message text, p_detail text DEFAULT NULL::text)              RETURNS void LANGUAGE plpgsql AS $function$              BEGIN                RAISE EXCEPTION '%', p_message USING ERRCODE = p_code, DETAIL = p_detail;              END;              $function$",
        )
        .await
        .expect("pg_raise platform function installs on the oracle");
    client
        .batch_execute("SELECT pg_advisory_unlock(60221042)")
        .await
        .expect("advisory unlock after the pg_raise install");
    client
        .execute(&format!("DROP TABLE IF EXISTS public.\"{table}\""), &[])
        .await
        .expect("drop test table");
    client
        .execute(
            &format!(
                "CREATE TABLE public.\"{table}\" (                   uuid uuid PRIMARY KEY DEFAULT uuidv7(),                    name text NOT NULL,                    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),                    created_by text NOT NULL DEFAULT 'system',                    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),                    updated_by text NOT NULL DEFAULT 'system',                    version int4 NOT NULL DEFAULT 1)"
            ),
            &[],
        )
        .await
        .expect("create test table");
}

fn write_row(name: &str) -> OrderedObject {
    let mut row = OrderedObject::new();
    row.insert("name", Value::string(name));
    row
}

/// Drive the governed write path end-to-end on one entity meta and count
/// emissions — create then update, the two write actions the spec
/// discriminates. Returns the recorded drafts.
async fn drive_writes(
    client: &tokio_postgres::Client,
    meta: &primebrick_dal_pg::meta::EntityMeta,
    api_name: &str,
) -> Vec<Value> {
    let write_meta = write_meta_from_entity(meta);
    let drafts = Arc::new(Mutex::new(Vec::new()));
    let port = RecordingPort {
        drafts: drafts.clone(),
    };
    let service = EntityService::new(
        client,
        &write_meta,
        || "spec-actor".to_string(),
        Some(&port),
        api_name,
    );
    let created = service
        .create(&write_row("alpha"))
        .await
        .expect("create on the live oracle");
    let uuid_value = created
        .get("uuid")
        .and_then(|v| v.as_str())
        .expect("create returns the uuid")
        .to_string();
    let version = created
        .get("version")
        .cloned()
        .expect("create returns the optimistic-locking version");
    let mut upd = OrderedObject::new();
    upd.insert("name", Value::string("beta"));
    upd.insert("version", version);
    service
        .update(&uuid_value, &upd)
        .await
        .expect("update on the live oracle");
    drafts.lock().expect("recording mutex").clone()
}

fn run_pg<Fut, Out>(f: impl FnOnce(tokio_postgres::Client) -> Fut) -> Out
where
    Fut: std::future::Future<Output = Out>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let url = connection_string();
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("connect to the live oracle");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        f(client).await
    })
}

#[test]
fn pg_events_false_emits_zero_events_on_governed_writes() {
    run_pg(|client| async move {
        provision(&client, "h6_spec_events_off").await;
        let drafts = drive_writes(&client, &EventsOffEntity::META, "events_off").await;
        assert_eq!(
            drafts.len(),
            0,
            "events = false silences EVERY write — create and update must emit nothing \
             (entityEventsEnabled: cfg === false → false, events.ts:186-193); \
             recorded {} drafts instead",
            drafts.len()
        );
    });
}

#[test]
fn pg_events_except_silences_only_the_listed_actions() {
    run_pg(|client| async move {
        provision(&client, "h6_spec_events_except").await;
        let drafts = drive_writes(&client, &EventsExceptEntity::META, "events_except").await;
        // create is in the except list (silenced), update is not (emitted):
        // exactly ONE draft, carrying action update.
        assert_eq!(
            drafts.len(),
            1,
            "except silences create but update must emit — expected exactly 1 draft, got {}",
            drafts.len()
        );
        let action = obj_get(&drafts[0], "event")
            .and_then(|e| obj_get(e, "action"))
            .and_then(|a| a.as_str());
        assert_eq!(
            action,
            Some("update"),
            "the surviving emission is the non-excepted action"
        );
    });
}

#[test]
fn pg_events_absent_emits_every_write_the_default() {
    run_pg(|client| async move {
        provision(&client, "h6_spec_events_default").await;
        let drafts = drive_writes(&client, &EventsDefaultEntity::META, "events_default").await;
        assert_eq!(
            drafts.len(),
            2,
            "absent = emitting by design — create AND update emit (non-vacuity proof: the \
             recording port works and the path emits when not silenced); got {}",
            drafts.len()
        );
    });
}
