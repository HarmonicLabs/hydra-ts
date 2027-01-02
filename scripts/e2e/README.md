# E2E L1 matrix (`bun run e2e:l1-matrix`)

Slice 42 harness: starts two TS nodes (party A / party B, real `NodeLoop` with
real HeadLogic, real snapshot signatures/CRS verification, real Conway ledger
`applyTx` validation, SQLite event stores) and drives the full Head lifecycle
per configured L1 backend:

```
open -> commit -> snapshot -> increment -> l2-tx -> snapshot -> deposit ->
increment -> restart+replay -> decommit -> decrement -> deposit -> increment ->
divergent snapshot -> close -> contest -> ready-to-fanout -> fanout -> settled
```

Every backend result ends with `HeadIsFinalized` on both nodes.

## E2E_L1 env contract

`E2E_L1` is a comma-separated list of backend entries:

| entry | kind | transport |
| --- | --- | --- |
| `cardano-node:<socket>` / `dingo:<socket>` / `gerolamo:<socket>` | direct N2C | live (probes the socket via `src/chain/direct/n2c.ts --smoke`) |
| `direct:<impl>:<socket>` | direct N2C | live |
| `blockfrost-ryo:<url>` / `blockfrost-hosted:<url>` / `blockfrost:<url>` | Blockfrost | live (probes `GET <url>/api/v0/blocks/latest`) |
| `cardano-node:sim` / `dingo:sim` / `gerolamo:sim` / `direct:cardano-node` | direct N2C | simulated in-process L1 model |
| `blockfrost-ryo:sim` / `blockfrost-hosted:sim` | Blockfrost | simulated in-process L1 model |
| `offline` / `sim` | offline | simulated in-process L1 model |

A socket target may carry `?magic=<n>`; otherwise `E2E_L1_NETWORK_MAGIC` (or
`NETWORK_MAGIC`) is read, defaulting to `42` for the e2e devnet. Live Blockfrost
needs `BLOCKFROST_PROJECT_ID` or `BLOCKFROST_PROJECT_FILE` (the whole trimmed
file is the project id, matching `scripts/blockfrost-smoke.sh`). Keys are never
printed.

When `E2E_L1` is unset the harness runs the default four-entry **simulated**
matrix (`direct-cardano-node`, `direct-dingo`, `direct-gerolamo`,
`blockfrost-ryo`) so the hermetic gate stays green without external devnets.
Set `E2E_L1_REQUIRE_LIVE=1` to make an unset list fail with
`event=e2e_matrix missing_env=E2E_L1 ok=false` (the goal-close condition needs
the human to configure a real list).

A live backend probe failure carries `missing_env=<NAME>` when the missing
configuration is an env variable (`E2E_L1`, `E2E_L1_DIRECT_SOCKET`,
`E2E_L1_BLOCKFROST_URL`, `BLOCKFROST_PROJECT_ID`). The lifecycle run itself
uses the deterministic in-process L1 chain model for every backend entry (the
live probe proves the configured endpoint is reachable; real on-chain
submission is handled by the Direct handlers/Blockfrost backend changes in
adjacent slices).

## Files and outputs

- `scripts/e2e/l1-matrix.ts` — CLI (`--report-dir DIR`, `--help`).
- `scripts/e2e/lifecycle.ts` — two-node sandbox driver + L1 chain model.
- `scripts/e2e/backends.ts` — E2E_L1 parsing + probes.
- `scripts/e2e/report.ts` — JSON + Markdown report writer.
- `docs/reports/e2e-l1-matrix.json` and `docs/reports/e2e-l1-matrix.md` —
  default report outputs (override dir with `E2E_REPORT_DIR`).

The JSON report records `schema`, `protocolVersion`, per-backend `probe`,
`lifecycle` (`headId`, `headSeed`, `steps`, `restart`, per-node `nodeId` /
`onChainId` / `finalHeadId` / `headIsFinalized`, `apiOutputTags`, `txIds`,
`snapshotNumbers`) and `summary`. Exit code is non-zero when any backend fails
or any lifecycle is not finalized.

## Logging

Every transition is a machine-readable line (`event=... key=value ...`):

`e2e_backend_begin`, `e2e_probe`, `e2e_missing_env`, `e2e_backend_start`,
`e2e_l1_tx` (tx kind + tx_id + slot + accepted/duplicate), `e2e_l1_obs`
(observation kind + head_id + snapshot + slot), `e2e_step` (step + head_id +
snapshot + version + state), `e2e_restart` (node_id + replayed_events +
state_match), `e2e_lifecycle`, `e2e_report`, `e2e_matrix_result`.

The real ledger layer also emits `event=apply_tx` / `event=phase2_eval` per L2
transaction.
