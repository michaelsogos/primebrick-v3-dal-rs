//! Per-service-schema patch registry (v2) — faithful port of dal-pg
//! patch-registry.ts (transcribed from the byte-proven python port
//! `primebrick-dal-py/src/primebrick_dal/migrations/patch_registry.py`).
//! The DDL is self-bootstrapping: the engine runs it unconditionally before
//! any read, so an empty database upgrades itself.

pub const PATCH_REGISTRY_TABLE: &str = "primebrick_database_patches";

pub fn patch_registry_ddl(schema: &str) -> String {
    let fq = format!("\"{schema}\".{PATCH_REGISTRY_TABLE}");
    format!(
        r#"CREATE SCHEMA IF NOT EXISTS "{schema}";
CREATE TABLE IF NOT EXISTS {fq} (
  patch_name     text PRIMARY KEY,
  content_sha256 text NOT NULL,
  status         text NOT NULL DEFAULT 'pending',
  signed_key_id  text,
  attempts       int  NOT NULL DEFAULT 0,
  duration_ms    int,
  error          text,
  applied_by     text,
  resolved_by    text,
  resolved_note  text,
  atomic         boolean NOT NULL DEFAULT true,
  applied_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS primebrick_database_patches_status_idx
  ON {fq} (status);
ALTER TABLE {fq} DROP COLUMN IF EXISTS severity;
"#
    )
}
