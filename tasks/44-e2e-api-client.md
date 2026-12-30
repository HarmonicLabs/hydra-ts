# 44-e2e-api-client — E2E: existing API client drives the TS node (hydra-tui / SDK)

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #43`

## Task

Prove API wire parity with a real existing client: connect a Hydra API client (prefer hydra-tui from the hydra docker image; fallback @meshsdk/hydra HydraProvider over HTTP+WS) to the TS node and drive open/commit/tx/close/fanout assertions from the client's view. Add `bun run e2e:tui` script + report.

## Asked vs inferred

- **Asked explicitly:** API compatibility is what makes the TS node a drop-in for clients built for hydra-node.
- **Inferred:** hydra-tui or SDK connects on api-port; events must parse; commands must work.
- **Out of scope:** no new API code beyond fixes found by the client.

## Acceptance

1. `bun run e2e:tui` exits 0 with client-driven lifecycle assertions in the report (events parsed, head state observed).
2. any API mismatch found is fixed in code (not vectors) or escalated needs-decision and tested.

## Files

- `scripts/e2e/**`
- `docs/reports/**`
- `src/api/** (fixes only)`
- `package.json`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `e2e: bun run e2e:tui`

## Decisions for the human

Open: hydra-tui availability in the docker image; if unavailable use @meshsdk/hydra from npm (network fetch allowed once) — record in report.
