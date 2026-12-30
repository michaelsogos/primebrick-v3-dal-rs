# primebrick-dal-macros

Entity authoring proc-macros of the Primebrick fabric — compile-time only.

**You never depend on this crate directly**: it is re-exported through
`primebrick-dal-pg` (tokio-style re-export pattern), so brick authors write
`#[entity]` / `#[column]` with a single dependency. This crate exists
separately because the Rust compiler requires proc-macros to live in their
own crate — it carries zero runtime logic.

Documentation: https://docs.primebrick.dev — repository:
https://github.com/michaelsogos/primebrick-v3-dal-rs

License: MIT
