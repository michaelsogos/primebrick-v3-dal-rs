#!/usr/bin/env bash
# chain — the maintainer-facing enforced sequence
# (arch-polyglot-rust-microservices.md §8.2):
#   fmt → clippy → test → cargo-deny → cargo-audit → arch-lint
# First failure stops. Canonical execution is inside the pinned dev
# container — see AGENTS.md, never on the host.
set -euo pipefail

REPO_NAME="$(basename "$PWD")"
echo "== chain: ${REPO_NAME}"

echo "-- step 1/6 fmt"
cargo fmt --all -- --check

echo "-- step 2/6 clippy"
cargo clippy --all-targets --locked -- -D warnings

echo "-- step 3/6 test"
cargo test --locked

echo "-- step 4/6 cargo-deny (licenses/bans/advisories)"
cargo deny check

echo "-- step 5/6 cargo-audit (vulnerability feed)"
cargo audit

echo "-- step 6/6 arch-lint — ORM/serde/registry-magic never direct deps (D-RS10)"
if grep -rniE '^[[:space:]]*(serde|serde_json|sqlx|diesel|sea-orm|inventory|linkme)[[:space:]]*=' --include='Cargo.toml' .; then
  echo "arch-lint RED: forbidden direct dependency in a Cargo.toml — the wire path is ext-json native, the registry is explicit, ORMs are banned (D-RS10/D-RS5/D-RS9)" >&2
  exit 1
fi

echo "== chain GREEN: ${REPO_NAME}"
