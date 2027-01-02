# 35-api-ws-events — API WebSocket event stream + ClientInput

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #34`

## Task

Port the WebSocket API: stream ServerOutput JSON events (all event types in api.yaml: head lifecycle, snapshot confirmed, tx, deposit, fanout progress, network connectivity...) at the API root; parse ClientInput messages (API commands) with ack/timeouts; replay historical events on connect respecting the addr/history filter; emit rejected-input reasons. Tests: golden event JSON, WS framing, replay order.

## Asked vs inferred

- **Asked explicitly:** clients live off the WS stream — hydra-tui and SDKs parse those events.
- **Inferred:** event types + shape strictly from contracts/api.yaml and ServerOutput.hs; replay from event store (27).
- **Out of scope:** no HTTP route changes (36 covers projections).

## Acceptance

1. `bun test tests/api.ws.test.ts` exits 0: every golden ServerOutput event is schema-valid and type-name equal; client inputs parse/reject correctly; replay on connect returns events in order.
2. txContainsAddr filter behaviour matched to golden case.
3. socket closes cleanly on node shutdown.

## Files

- `src/api/ws.ts`
- `src/api/serverOutput.ts`
- `src/api/clientInput.ts`
- `tests/api.ws.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/api.ws.test.ts --timeout 60000`

## Research

- WSServer.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/WSServer.hs
- ServerOutput.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/ServerOutput.hs
- ClientInput.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/ClientInput.hs

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

> review-reject 2027-01-02T09:40:29.611Z — Scope passes: diff only adds slice-35 files (src/api/ws.ts, clientInput.ts, serverOutput.ts, tests/api.ws.test.ts) plus the pipeline's routine MEMORY.md/research/SOURCES.md artifacts; contracts/** and conformance/vectors/** untouched, no drive-by refactors.; not retried until a human resets the status
