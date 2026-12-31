//! RS-W73 — the audit actor-resolution spec, end-user shaped.
//!
//! What the spec measures (the END-USER result, never the mechanism):
//! the audit page shows WHO acted — the frozen `changed_by_name` written
//! into the audit row at write time. The reference contract
//! (primebrick-dal-v3 entity-service.ts:410-457, `resolveActorName`):
//!
//!   - `machine:<uuid>` actors resolve through `public.machine_profiles`
//!     (column `name`) — checked BEFORE the uuid test, exactly like a bare
//!     user uuid resolves through `public.user_profiles`. Miss degrades to
//!     null (the read-time COALESCE keeps the raw actor visible).
//!   - bare uuid actors resolve through `public.user_profiles` (column
//!     `display_name`) — WITHOUT any deleted filter: attribution is frozen
//!     history, a user deleted AFTER the action keeps their name on the
//!     rows they wrote. Miss degrades to null.
//!   - non-uuid actors (`system`, `migration-*`, nats subjects) are
//!     self-describing — the raw value IS the name.
//!
//! RED expectation at authoring time (the two measured divergences):
//!   1. rust has NO machine branch — `machine:<uuid>` is not uuid-shaped
//!      (44 chars) so the raw string lands in `changed_by_name` instead of
//!      the machine's name;
//!   2. rust filters `AND deleted_at IS NULL` on the user lookup — a
//!      soft-deleted user resolves to NULL where the reference resolves
//!      the display name.
//!
//! Fail-closed against a live PostgreSQL (the decimal-lane convention):
//! `PBD_PG_CONNECTION` missing means FAIL with instructions, never a
//! silent skip. Governed oracle shape: the dev-stack spec-env fixture
//! (RS-W71 doctrine — `dev-stack start spec-env`, never a manual
//! container).

use primebrick_core::{OrderedObject, Value};
use primebrick_dal_pg::executor::{WriteEntityMeta, write_audit_row};
use primebrick_dal_pg::meta::EventsMeta;

const CONNECTION_ENV_VAR: &str = "PBD_PG_CONNECTION";

fn connection_string() -> String {
    std::env::var(CONNECTION_ENV_VAR).unwrap_or_else(|_| {
        panic!(
            "{CONNECTION_ENV_VAR} is not set — the audit-resolution harness requires a live PostgreSQL. \
             Governed shape (RS-W71): `dev-stack start spec-env` brings up the spec-decimal-pg \
             fixture; run inside the spec-decimal-net network with \
             {CONNECTION_ENV_VAR}=\"host=spec-decimal-pg user=postgres password=postgres dbname=postgres\"."
        )
    })
}

/// The minimal write meta — audit attribution is resolution-only: no
/// columns are needed because the spec drives `write_audit_row` directly,
/// the exact function the governed write path calls.
fn audit_meta(table: &str) -> WriteEntityMeta {
    WriteEntityMeta {
        entity_class: "W73SpecEntity".to_string(),
        table: table.to_string(),
        schema: "public".to_string(),
        columns: vec![],
        domain_order: vec![],
        audit_trail: true,
        events: EventsMeta::Emitting,
    }
}

/// Identity fixtures mirroring the measured platform shape (dev database
/// census 2026-12-31): `user_profiles` keyed on uuid WITH deleted_at,
/// `machine_profiles` keyed on uuid WITHOUT any deleted/active filter in
/// the resolution contract. One advisory lock guards the concurrent
/// creation exactly like the authoring-surface fixture does.
async fn provision(client: &tokio_postgres::Client) {
    client
        .batch_execute("SELECT pg_advisory_lock(73310173)")
        .await
        .expect("advisory lock for the identity fixture install");
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS public.user_profiles (\
                uuid uuid PRIMARY KEY,\
                display_name text,\
                deleted_at timestamptz\
            );\
            CREATE TABLE IF NOT EXISTS public.machine_profiles (\
                uuid uuid PRIMARY KEY,\
                name text NOT NULL\
            );",
        )
        .await
        .expect("identity fixture tables install on the oracle");
    client
        .batch_execute("SELECT pg_advisory_unlock(73310173)")
        .await
        .expect("advisory unlock after the identity fixture install");
}

/// One audit table per test — the physical shape the write path targets:
/// the resolution column is `changed_by_name`, the byte the user reads.
async fn provision_audit_table(client: &tokio_postgres::Client, table: &str) {
    client
        .execute(
            &format!("DROP TABLE IF EXISTS public.\"{table}_audit\""),
            &[],
        )
        .await
        .expect("drop audit table");
    client
        .execute(
            &format!(
                "CREATE TABLE public.\"{table}_audit\" (\
                    id bigserial PRIMARY KEY,\
                    entity_uuid uuid NOT NULL,\
                    action text NOT NULL,\
                    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),\
                    changed_by text NOT NULL,\
                    changed_by_name text,\
                    version int4 NOT NULL,\
                    delta jsonb NOT NULL\
                )"
            ),
            &[],
        )
        .await
        .expect("create audit table");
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

/// Write one audit row through the exact production function and read
/// back the frozen attribution — the end-user byte.
async fn write_and_read_back(
    client: &tokio_postgres::Client,
    table: &str,
    actor: &str,
) -> Option<String> {
    let delta = OrderedObject::new();
    write_audit_row(
        client,
        &audit_meta(table),
        None,
        "018f3c7e-0000-7000-8000-000000000001",
        "update",
        actor,
        &Value::bigint(2),
        &delta,
    )
    .await
    .expect("audit row write lands");
    let row = client
        .query_one(
            &format!(
                "SELECT changed_by_name FROM public.\"{table}_audit\" ORDER BY id DESC LIMIT 1"
            ),
            &[],
        )
        .await
        .expect("read back the audit row");
    row.get(0)
}

// ── the machine branch — RED at authoring time: rust has no such branch ──

#[test]
fn machine_actor_resolves_to_machine_name() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_machine_hit").await;
        client
            .execute(
                "INSERT INTO public.machine_profiles (uuid, name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&uuid::Uuid::parse_str("018f3c7e-aaaa-7000-8000-0000000000aa").unwrap(), &"etl-bot"],
            )
            .await
            .expect("machine fixture row lands");
        let resolved = write_and_read_back(
            &client,
            "w73_machine_hit",
            "machine:018f3c7e-aaaa-7000-8000-0000000000aa",
        )
        .await;
        assert_eq!(
            resolved.as_deref(),
            Some("etl-bot"),
            "machine:<uuid> must resolve through public.machine_profiles — the reference contract              (entity-service.ts:421-436)"
        );
    })
}

#[test]
fn unknown_machine_actor_resolves_to_null() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_machine_miss").await;
        let resolved = write_and_read_back(
            &client,
            "w73_machine_miss",
            "machine:018f3c7e-bbbb-7000-8000-0000000000bb",
        )
        .await;
        assert_eq!(
            resolved, None,
            "unknown machine degrades to null — the read-time COALESCE keeps the raw actor visible"
        );
    })
}

// ── the user branch — the deleted-filter divergence is the central RED ──

#[test]
fn user_actor_resolves_to_display_name() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_user_hit").await;
        client
            .execute(
                "INSERT INTO public.user_profiles (uuid, display_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[
                    &uuid::Uuid::parse_str("018f3c7e-cccc-7000-8000-0000000000cc").unwrap(),
                    &"Ada Lovelace",
                ],
            )
            .await
            .expect("user fixture row lands");
        let resolved = write_and_read_back(
            &client,
            "w73_user_hit",
            "018f3c7e-cccc-7000-8000-0000000000cc",
        )
        .await;
        assert_eq!(resolved.as_deref(), Some("Ada Lovelace"));
    })
}

#[test]
fn soft_deleted_user_still_resolves() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_user_deleted").await;
        client
            .execute(
                "INSERT INTO public.user_profiles (uuid, display_name, deleted_at) VALUES ($1, $2, clock_timestamp()) ON CONFLICT DO NOTHING",
                &[
                    &uuid::Uuid::parse_str("018f3c7e-dddd-7000-8000-0000000000dd").unwrap(),
                    &"Grace Hopper",
                ],
            )
            .await
            .expect("soft-deleted user fixture row lands");
        let resolved = write_and_read_back(
            &client,
            "w73_user_deleted",
            "018f3c7e-dddd-7000-8000-0000000000dd",
        )
        .await;
        assert_eq!(
            resolved.as_deref(),
            Some("Grace Hopper"),
            "attribution is frozen history — the reference has NO deleted filter on the resolution              lookup (hasDeletedAtColumn is false for UserProfileRefEntity, query-builder.ts:386):              a user deleted AFTER the action keeps their name on the rows they wrote"
        );
    })
}

#[test]
fn unknown_user_actor_resolves_to_null() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_user_miss").await;
        let resolved = write_and_read_back(
            &client,
            "w73_user_miss",
            "018f3c7e-eeee-7000-8000-0000000000ee",
        )
        .await;
        assert_eq!(resolved, None);
    })
}

// ── self-describing actors — already conformant, pinned against drift ────

#[test]
fn system_actor_is_self_describing() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_system").await;
        let resolved = write_and_read_back(&client, "w73_system", "system").await;
        assert_eq!(resolved.as_deref(), Some("system"));
    })
}

#[test]
fn migration_actor_is_self_describing() {
    run_pg(|client| async move {
        provision(&client).await;
        provision_audit_table(&client, "w73_migration").await;
        let resolved =
            write_and_read_back(&client, "w73_migration", "migration-2026-01-01-seed").await;
        assert_eq!(resolved.as_deref(), Some("migration-2026-01-01-seed"));
    })
}
