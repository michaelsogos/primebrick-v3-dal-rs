# primebrick-dal-pg

PostgreSQL data-access layer of the Primebrick fabric — metadata, SQL, migrations + entity authoring macros.

Part of the Primebrick polyglot conformance program — Rust lane.
Governing plan: `primebrick-workspace/ai-plans/arch-polyglot-rust-microservices.md`.

## Development

Everything runs inside the pinned dev container — see `AGENTS.md` for the
exact commands. The chain (`scripts/chain.sh`) is the gate:
fmt → clippy → test → cargo-deny → cargo-audit → arch-lint.
