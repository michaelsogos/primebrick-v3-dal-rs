#!/usr/bin/env bash
# chain — the maintainer-facing enforced sequence
# (arch-polyglot-rust-microservices.md §8.2):
#   fmt → clippy → test → cargo-deny → cargo-audit → arch-lint
# First failure stops. Canonical execution is inside the pinned dev
# container — see AGENTS.md, never on the host.
set -euo pipefail

REPO_NAME="$(basename "$PWD")"
echo "== chain: ${REPO_NAME}"

# Target-dir law (RS-W62): inside a container the target tree must NEVER be
# the repo checkout — through a Windows bind mount every artifact write pays
# the virtiofs wall (measured 2026-12-30: write 90x, read-back 447x, 67s of
# pure friction for a no-op validation). The governed entrypoint
# scripts/chain-container.sh passes CARGO_TARGET_DIR explicitly; this default
# is the enforcement half — any invocation inside docker is native-target by
# construction, even a hand-written one. Host execution (never canonical)
# keeps the cargo default.
if [ -f /.dockerenv ] && [ -z "${CARGO_TARGET_DIR:-}" ]; then
  export CARGO_TARGET_DIR="/cargo-targets/${REPO_NAME}"
fi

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
