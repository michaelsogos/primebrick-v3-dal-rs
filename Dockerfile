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
# git is required by cargo-deny/cargo-audit to fetch the RustSec advisory
# database — the slim base does not ship it (RS-W00 empirical, chain step 4).
FROM runtime AS dev
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add rustfmt clippy \
 && cargo install cargo-deny --locked --version 0.22.3 \
 && cargo install cargo-audit --locked --version 0.23.0
ENV CARGO_TERM_COLOR=always
