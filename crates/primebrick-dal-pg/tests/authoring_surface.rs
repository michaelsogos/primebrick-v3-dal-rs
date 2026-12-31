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
