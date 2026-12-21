//! Database migration machinery — the engine, patch provenance (signed
//! manifest), patch-file segmentation, and the self-bootstrapping registry.
//! Faithful port of dal-pg engine.ts/manifest.ts/sql-splitter.ts/
//! patch-registry.ts, transcribed from the byte-proven python port.

pub mod engine;
pub mod manifest;
pub mod patch_registry;
pub mod sql_splitter;
