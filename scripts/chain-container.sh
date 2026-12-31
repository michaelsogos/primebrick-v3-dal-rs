#!/usr/bin/env bash
# chain-container.sh — the governed container invocation of scripts/chain.sh.
#
# RS-W62: the chain compiles — thousands of small artifact files per run. On
# a Windows bind mount every one of them pays the virtiofs wall (measured
# 2026-12-30: write 90x, read-back 447x, 67s of pure friction for a no-op
# validation). The target tree therefore lives in the linux-native named
# volume `primebrick-rs-chain-targets` — never in the repo checkout. chain.sh
# enforces the same law in-container (CARGO_TARGET_DIR default): this wrapper
# is the persistence half of the contract, the enforcement half lives inside.
#
# Host-side glue, Windows machine doctrine: resolves its own repo location,
# works identically for the machine checkout and any lane clone. Byte-identical
# across the three library repos — self-locating, never edited per repo.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO_NAME="$(basename "$REPO_ROOT")"

# git-bash: pwd -W emits the Windows form (D:/git/primebrick/...) — the form
# docker.exe understands as a mount source. Linux hosts: plain pwd.
if WIN_ROOT="$(cd "$REPO_ROOT" && pwd -W 2>/dev/null)"; then :; else WIN_ROOT="$REPO_ROOT"; fi
WIN_ROOT="${WIN_ROOT%/.}"

case "$WIN_ROOT" in
  D:/git/primebrick/*)
    REL="${WIN_ROOT#D:/git/primebrick/}"
    ;;
  *)
    echo "chain-container: repo fuori da D:/git/primebrick ($WIN_ROOT) — la macchina canonica monta quel solo albero; rifiuto invece di indovinare il mount" >&2
    exit 2
    ;;
esac

IMAGE="${REPO_NAME}:dev"

# Optional dedicated network + curated env forwarding (decimal: the spec-env
# oracle — dev-stack start spec-env brings up spec-decimal-pg on
# spec-decimal-net; PG parity tests are fail-closed without it).
NETWORK_ARGS=()
if [ -n "${CHAIN_NETWORK:-}" ]; then NETWORK_ARGS=(--network "$CHAIN_NETWORK"); fi
ENV_ARGS=()
if [ -n "${PBD_PG_CONNECTION:-}" ]; then ENV_ARGS=(-e "PBD_PG_CONNECTION=$PBD_PG_CONNECTION"); fi
MSYS_NO_PATHCONV=1 docker run --rm \
  --name "spec-rs-chain-${REPO_NAME}-$$" \
  --label com.docker.compose.project=prime-bricks-specs \
  ${NETWORK_ARGS[@]+"${NETWORK_ARGS[@]}"} \
  ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} \
  -v "D:/git/primebrick:/ws" \
  -v primebrick-rs-cargo-registry:/usr/local/cargo/registry \
  -v primebrick-rs-cargo-git:/usr/local/cargo/git \
  -v primebrick-rs-chain-targets:/cargo-targets \
  -e "CARGO_TARGET_DIR=/cargo-targets/${REPO_NAME}" \
  -w "/ws/${REL}" \
  "$IMAGE" bash scripts/chain.sh "$@"
