//! primebrick-dal-pg — PostgreSQL data-access layer of the Primebrick fabric.
//!
//! Baseline scaffold RS-W00 — domain lands surface-per-surface against the
//! conformance harness, never before its spec exists.

// The authoring macros expand to paths rooted at `::primebrick_dal_pg` —
// this alias lets the same expansion compile inside the crate itself
// (unit tests, doctest entities) without a special case.
extern crate self as primebrick_dal_pg;

pub mod entity_service;
pub mod meta;
pub mod query_plane;
pub mod ram_index;
pub mod sqlgen;
pub mod typemap;
pub mod types_uuid;
pub mod tzif;

// The proc-macro crate is compile-time only — brick authors never name it:
// the authoring surface is re-exported through the dal facade (plan §5.3).
pub use primebrick_dal_macros::entity;

// The macro injects audit fields typed in `time` — re-exported so consumers
// of the expansion never need their own pin for the injected surface.
pub use time;

#[cfg(test)]
mod tests {
    use crate::meta::PrimebrickEntity;

    // The census shape of the conformance surface, in miniature: full
    // capability composition with inference coverage — the non-vacuity proof
    // of the authoring macro inside the crate itself.
    #[crate::entity(table = "customer", schema = "crm", auditable, deletable)]
    pub struct CustomerEntity {
        #[key]
        #[column(pg_type = "uuid")]
        pub uuid: String,
        #[unique]
        #[column(length = 100)]
        pub vat_number: String,
        pub notes: Option<String>,
        pub label: String,
        pub line_count: i64,
        pub active: bool,
        pub placed_at: crate::time::OffsetDateTime,
    }

    #[test]
    fn entity_meta_injects_capability_columns_parent_first() {
        let meta = CustomerEntity::META;
        assert_eq!(meta.table, "customer");
        assert_eq!(meta.schema, "crm");
        assert!(meta.auditable && meta.deletable);
        let names: Vec<&str> = meta.columns.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "created_at",
                "created_by",
                "updated_at",
                "updated_by",
                "version",
                "deleted_at",
                "deleted_by",
                "uuid",
                "vat_number",
                "notes",
                "label",
                "line_count",
                "active",
                "placed_at"
            ]
        );
    }

    #[test]
    fn entity_meta_semantic_pins_and_defaults() {
        let meta = CustomerEntity::META;
        let col = |n: &str| meta.columns.iter().find(|c| c.name == n).unwrap();
        assert_eq!(col("version").pg_type, "int4");
        assert_eq!(col("version").default_sql, Some("1"));
        assert_eq!(col("created_at").default_sql, Some("clock_timestamp()"));
        assert_eq!(col("created_by").default_sql, Some("'system'"));
        assert_eq!(col("created_by").ref_entity, Some("user_profile"));
        assert!(col("deleted_at").nullable);
        assert!(!col("created_at").nullable);
        assert_eq!(col("deleted_by").deletable, Some("deleted_by"));
        // uuid key rule — the canonical generated identity
        assert_eq!(col("uuid").default_sql, Some("uuidv7()"));
        assert!(col("uuid").key);
        // inference — Rust types are authoritative, never erased
        assert_eq!(col("vat_number").pg_type, "varchar(100)");
        assert_eq!(col("label").pg_type, "text");
        assert_eq!(col("line_count").pg_type, "int8");
        assert_eq!(col("active").pg_type, "boolean");
        assert_eq!(col("placed_at").pg_type, "timestamptz");
        assert!(col("notes").nullable);
        assert!(!col("label").nullable);
    }
}
pub mod display_template;
pub mod entity_events;
pub mod entity_registry;
pub mod executor;
pub mod field_read_path;
pub mod field_write_path;
pub mod meta_derivation;
pub mod meta_merge;
pub mod migrations;
pub mod schema_diff;
pub mod schema_domain;
pub mod sequence_runtime;
