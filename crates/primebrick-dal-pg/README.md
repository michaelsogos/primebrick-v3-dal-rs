# primebrick-dal-pg

PostgreSQL data-access layer of the Primebrick fabric — entity metadata model,
type-driven SQL generation, write/read path with optimistic concurrency,
audit trail, migration engine.

Entity authoring uses the companion proc-macro crate `primebrick-dal-macros`,
re-exported through this crate: brick authors depend on `primebrick-dal-pg`
only and write `#[entity]` / `#[column]` directly.

```toml
[dependencies]
primebrick-dal-pg = "=3.0.0"
```

Part of the Primebrick polyglot fabric — the Rust implementation is measured
byte-for-byte against the language-neutral contract
(`primebrick-v3-fabric-spec`) across 47 conformance surfaces.

Documentation: https://docs.primebrick.dev — repository:
https://github.com/michaelsogos/primebrick-v3-dal-rs

License: MIT
