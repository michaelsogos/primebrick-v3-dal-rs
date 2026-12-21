# syntax=docker/dockerfile:1
# primebrick-v3-dal-rs — ONE multi-stage Dockerfile (dev-container doctrine):
# the `runtime` baseline IS the production toolchain exactly — the pinned
# Rust 1.100.1. `dev` is a purely additive layer activated at docker level
# (--target dev), never in project files.
# Measured fact (RS-W00): the slim base ships cargo/rustc but NOT
# rustfmt/clippy — they are component-added here.

# -- runtime -- production baseline toolchain (pinned exact) -----------------
FROM rust:1.100.1-slim-trixie AS runtime
WORKDIR /src

# -- dev -- additive layer: enforcement tooling, pinned exact ----------------
FROM runtime AS dev
RUN rustup component add rustfmt clippy \
 && cargo install cargo-deny --locked --version 0.22.3 \
 && cargo install cargo-audit --locked --version 0.23.0
ENV CARGO_TERM_COLOR=always
