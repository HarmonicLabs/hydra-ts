#!/usr/bin/env bash
# Fetch or verify the pinned hydra 2.5.0 wire contracts.
#
#   scripts/fetch-contracts.sh --check   (default) sha256sum -c contracts/SHA256SUMS
#   scripts/fetch-contracts.sh --fetch   re-download every artifact from upstream at the
#                                        pinned commit and compare its sha256 with contracts/
#                                        (proves the vendored copies came from that commit).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTRACTS="$HERE/contracts"
COMMIT="$(sed -n 's/^commit: //p' "$CONTRACTS/VERSION")"
[[ -n "$COMMIT" ]] || { echo "no commit in $CONTRACTS/VERSION" >&2; exit 2; }
BASE="https://raw.githubusercontent.com/cardano-scaling/hydra/$COMMIT"
MODE="${1:---check}"
TMP=""
cleanup() { [[ -n "$TMP" ]] && rm -rf "$TMP"; }
trap cleanup EXIT

check() {
  ( cd "$CONTRACTS" && sha256sum -c SHA256SUMS )
}

fetch() {
  TMP="$(mktemp -d)"
  local tmp="$TMP"
  # upstream path : local path
  local MAP=(
    "hydra-plutus/scripts/vHead.plutus:scripts/vHead.plutus"
    "hydra-plutus/scripts/mHead.plutus:scripts/mHead.plutus"
    "hydra-plutus/scripts/vCRS.plutus:scripts/vCRS.plutus"
    "hydra-plutus/plutus.json:plutus.json"
    "hydra-plutus/trusted_setup.json:trusted_setup.json"
    "hydra-node/json-schemas/api.yaml:api.yaml"
    "hydra-node/json-schemas/common.yaml:common.yaml"
    "hydra-tx/golden/ReasonablySized%20(Tx%20ConwayEra).json:golden/ReasonablySized-tx-conway.json"
    "hydra-tx/genesis/protocol-parameters-dijkstra.json:genesis/protocol-parameters-dijkstra.json"
    "LICENSE:LICENSE"
  )
  local bad=0
  mkdir -p "$tmp/golden" "$tmp/genesis" "$tmp/scripts"
  for entry in "${MAP[@]}"; do
    local src="${entry%%:*}" dst="${entry#*:}"
    curl -fsSL --retry 3 "$BASE/$src" -o "$tmp/$dst"
    local up down
    up="$(sha256sum "$tmp/$dst" | cut -d' ' -f1)"
    down="$(sha256sum "$CONTRACTS/$dst" | cut -d' ' -f1)"
    if [[ "$up" == "$down" ]]; then
      echo "ok    $dst"
    else
      echo "DIFF  $dst  upstream=$up local=$down" >&2; bad=1
    fi
  done
  # networks.json is the 2.5.0 slice of the upstream file, derived the same way it was vendored
  curl -fsSL --retry 3 "$BASE/hydra-node/networks.json" -o "$tmp/networks-full.json"
  python3 - "$tmp/networks-full.json" "$CONTRACTS/networks.json" <<'PY' || bad=1
import json, sys, hashlib
full = json.load(open(sys.argv[1]))
slice = {net: v["2.5.0"] for net, v in full.items() if "2.5.0" in v}
want = json.load(open(sys.argv[2]))
if slice != want:
    sys.stderr.write("DIFF  networks.json (derived 2.5.0 slice differs)\n")
    sys.exit(1)
print("ok    networks.json (derived 2.5.0 slice matches)")
PY
  exit "$bad"
}

case "$MODE" in
  --check) check ;;
  --fetch) fetch ;;
  *) echo "usage: scripts/fetch-contracts.sh [--check|--fetch]" >&2; exit 2 ;;
esac
