#!/usr/bin/env bash
# Slice 38 — Direct N2C smoke probe.
#
# Proves N2C handshake + LocalChainSync (findIntersect origin, requestNext) +
# LocalStateQuery (systemStart, currentEra, eraHistory, pparams, genesis,
# epochNo, chainPoint) + TimeHandle against a live node-to-client socket.
#
# Usage:
#   N2C_SOCKET=/path/to/node.socket NETWORK_MAGIC=42 N2C_NODE=cardano-node \
#     bash scripts/n2c-smoke.sh
#
# Env contract (resolved per standing-goal rule; recorded in MEMORY.md):
#   N2C_SOCKET            Unix node-to-client socket path. When absent the
#                         script reports a skip with reason=no_n2c_socket and
#                         exits 0 (nothing to probe).
#   NETWORK_MAGIC         Required when N2C_SOCKET is set. Missing/invalid ->
#                         reports reason=missing_network_magic and exits 2.
#   N2C_NODE              Optional node label for every event (default "node");
#                         use "cardano-node", "dingo" or "gerolamo" to record the
#                         implementation + accepted N2C version per node.
#   N2C_TIMEOUT_MS        Optional per-message timeout (default 5000).
#   N2C_SMOKE_WRONG_MAGIC Optional "1"/"true": also probe network_magic+1 and
#                         require the node to reject the handshake.
#   N2C_SMOKE_MONITOR     Optional "1"/"true": also probe LocalTxMonitor
#                         (acquire / getSizes / nextTx / release / done).
#
# Output is machine-readable event lines: event=<name> key=value ...
# Exit codes: 0 = smokes passed or skipped; 1 = probe failed; 2 = bad env.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

NODE_LABEL="${N2C_NODE:-node}"
SOCKET_VALUE="${N2C_SOCKET:-}"
MAGIC_VALUE="${NETWORK_MAGIC:-}"
TIMEOUT_MS="${N2C_TIMEOUT_MS:-5000}"

if [[ -z "${SOCKET_VALUE}" ]]; then
  echo "event=n2c_smoke node=${NODE_LABEL} skip=true ok=true reason=no_n2c_socket"
  exit 0
fi

if [[ ! "${TIMEOUT_MS}" =~ ^[0-9]+$ ]] || [[ "${TIMEOUT_MS}" -le 0 ]]; then
  echo "event=n2c_smoke node=${NODE_LABEL} skip=false ok=false reason=invalid_timeout_ms"
  exit 2
fi

if [[ -z "${MAGIC_VALUE}" ]]; then
  echo "event=n2c_smoke node=${NODE_LABEL} skip=false ok=false reason=missing_network_magic"
  exit 2
fi

if [[ ! "${MAGIC_VALUE}" =~ ^[0-9]+$ ]]; then
  echo "event=n2c_smoke node=${NODE_LABEL} skip=false ok=false reason=invalid_network_magic"
  exit 2
fi

if ! command -v bun >/dev/null 2>&1; then
  echo "event=n2c_smoke node=${NODE_LABEL} skip=false ok=false reason=bun_not_found"
  exit 2
fi

if [[ ! -S "${SOCKET_VALUE}" ]]; then
  echo "event=n2c_smoke node=${NODE_LABEL} skip=false ok=false reason=socket_not_a_socket"
  exit 2
fi

EXTRA_FLAGS=()
case "${N2C_SMOKE_WRONG_MAGIC:-}" in
  1|true|TRUE|yes|YES) EXTRA_FLAGS+=(--wrong-magic) ;;
esac
case "${N2C_SMOKE_MONITOR:-}" in
  1|true|TRUE|yes|YES) EXTRA_FLAGS+=(--monitor) ;;
esac

cd "${ROOT}"

bun "${ROOT}/src/chain/direct/n2c.ts" \
  --smoke \
  --socket "${SOCKET_VALUE}" \
  --magic "${MAGIC_VALUE}" \
  --node "${NODE_LABEL}" \
  --timeout-ms "${TIMEOUT_MS}" \
  "${EXTRA_FLAGS[@]}"
status=$?

if [[ ${status} -eq 0 ]]; then
  echo "event=n2c_smoke node=${NODE_LABEL} magic=${MAGIC_VALUE} skip=false ok=true"
  exit 0
fi

echo "event=n2c_smoke node=${NODE_LABEL} magic=${MAGIC_VALUE} skip=false ok=false reason=probe_failed exit_code=${status}"
exit ${status}
