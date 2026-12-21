//! primebrick-dal-pg — PostgreSQL data-access layer of the Primebrick fabric.
//!
//! Baseline scaffold RS-W00 — domain lands surface-per-surface against the
//! conformance harness, never before its spec exists.

pub mod typemap;
pub mod tzif;

#[cfg(test)]
mod tests {
    #[test]
    fn baseline_scaffold_compiles() {
        // non-vacuous baseline: the crate exists, compiles and links a test binary.
        assert!(!env!("CARGO_PKG_NAME").is_empty());
    }
}
