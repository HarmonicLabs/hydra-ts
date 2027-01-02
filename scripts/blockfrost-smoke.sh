#!/usr/bin/env bash
# Slice 41 — Blockfrost backend smoke (`--smoke`).
#
# Optional LIVE preprod smoke: queries /genesis (network comes from the
# service), /blocks/latest (tip), /epochs/latest/parameters, optionally one
# address UTxO list, and optionally submits a signed tx CBOR + awaits inclusion
# when BLOCKFROST_SMOKE_TX_CBOR (hex) is set.
#
# Environment note (observed 2027-01-02): Blockfrost's hosted preprod endpoint
# (https://cardano-preprod.blockfrost.io) now answers HTTP 410 Gone ("The
# Blockfrost Preprod API has been permanently discontinued"); pass BLOCKFROST_URL
# to point at a live hosted network or a self-hosted blockfrost-backend-ryo URL.
# Without a key env the script reports the named skip
# `event=blockfrost_smoke skip=true ok=true reason=no_blockfrost_key` and exits
# 0 (nothing to probe).
#
# Usage:
#   BLOCKFROST_PROJECT_FILE=blockfrost-project.txt \
#     bash scripts/blockfrost-smoke.sh
#   BLOCKFROST_PROJECT_ID=<project-id> BLOCKFROST_URL=https://cardano-preprod.blockfrost.io \
#     bash scripts/blockfrost-smoke.sh
#
# Env contract (resolved per standing-goal rule; recorded in MEMORY.md):
#   BLOCKFROST_PROJECT_FILE   Path to a project id file. The whole stripped file
#                             content is the project id (sent verbatim as the
#                             project_id header); it does NOT select the network.
#   BLOCKFROST_PROJECT_ID     Direct project id when no project file is given.
#                             One of FILE / ID is required for a live run; with
#                             neither set the script skips with
#                             reason=no_blockfrost_key.
#   BLOCKFROST_URL            Optional base URL (no /api/v0 suffix required); the
#                             client appends /api/v0. Defaults to the preprod
#                             hosted API https://cardano-preprod.blockfrost.io.
#   BLOCKFROST_TIMEOUT_MS     Optional per-request HTTP timeout (default 30000).
#   BLOCKFROST_SMOKE_ADDRESS  Optional bech32 address to list UTxOs for.
#   BLOCKFROST_SMOKE_TX_CBOR  Optional signed tx CBOR hex to submit and await.
#
# Output is machine-readable event lines: event=<name> key=value ...
# Exit codes: 0 = smoke passed or skipped; 1 = probe failed; 2 = bad env.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

KEY_FILE="${BLOCKFROST_PROJECT_FILE:-}"
KEY_ID="${BLOCKFROST_PROJECT_ID:-}"
URL_VALUE="${BLOCKFROST_URL:-}"
TIMEOUT_MS="${BLOCKFROST_TIMEOUT_MS:-30000}"

for arg in "$@"; do
  case "${arg}" in
    --smoke) ;;
    *) echo "event=blockfrost_smoke skip=false ok=false reason=unknown_argument"; exit 2 ;;
  esac
done

if [[ -z "${KEY_FILE}" && -z "${KEY_ID}" ]]; then
  echo "event=blockfrost_smoke skip=true ok=true reason=no_blockfrost_key"
  exit 0
fi

if [[ -n "${KEY_FILE}" && ! -r "${KEY_FILE}" ]]; then
  echo "event=blockfrost_smoke skip=false ok=false reason=project_file_missing path=${KEY_FILE}"
  exit 2
fi

if [[ ! "${TIMEOUT_MS}" =~ ^[0-9]+$ ]] || [[ "${TIMEOUT_MS}" -le 0 ]]; then
  echo "event=blockfrost_smoke skip=false ok=false reason=invalid_timeout_ms"
  exit 2
fi

if ! command -v bun >/dev/null 2>&1; then
  echo "event=blockfrost_smoke skip=false ok=false reason=bun_not_found"
  exit 2
fi

if [[ -z "${URL_VALUE}" ]]; then
  URL_VALUE="https://cardano-preprod.blockfrost.io"
fi

EXTRA_ARGS=()
if [[ -n "${KEY_FILE}" ]]; then
  EXTRA_ARGS+=(--project-file "${KEY_FILE}")
else
  EXTRA_ARGS+=(--project-id "${KEY_ID}")
fi
if [[ -n "${BLOCKFROST_SMOKE_ADDRESS:-}" ]]; then
  EXTRA_ARGS+=(--address "${BLOCKFROST_SMOKE_ADDRESS}")
fi
if [[ -n "${BLOCKFROST_SMOKE_TX_CBOR:-}" ]]; then
  EXTRA_ARGS+=(--submit-cbor "${BLOCKFROST_SMOKE_TX_CBOR}")
fi

cd "${ROOT}"

bun "${ROOT}/src/chain/blockfrost.ts" \
  --smoke \
  --url "${URL_VALUE}" \
  --timeout-ms "${TIMEOUT_MS}" \
  "${EXTRA_ARGS[@]}"
status=$?

if [[ ${status} -eq 0 ]]; then
  echo "event=blockfrost_smoke skip=false ok=true"
  exit 0
fi

echo "event=blockfrost_smoke skip=false ok=false reason=probe_failed exit_code=${status}"
exit ${status}
