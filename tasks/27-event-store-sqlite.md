# 27-event-store-sqlite — SQLite event store (hydra.db) + rotation/replay

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #26`

## Task

Implement the persistence layer with bun:sqlite in persistence-dir: hydra.db event store (append StateEvent, replay, state snapshot file + rotate-after semantics like hydra-node's event source). Replay of a store yields the exact NodeState; crash recovery leaves the log readable; no dual-write between state and events.

## Asked vs inferred

- **Asked explicitly:** restart/replay of a Head must resume from persisted state events.
- **Inferred:** event-sourced semantics from hydra-node Node/State + SQLite event store; our schema need not be Haskell's, but replay must equal in-session state.
- **Out of scope:** no timer wiring or node loop (29).

## Acceptance

1. `bun test tests/eventStore.test.ts` exits 0: replay of N state events reproduces state mutation equally; rotation leaves a compact store that replays identically.
2. corrupt/truncated tail handled (last valid state) with a named error path.
3. two writers refused with a lock.

## Files

- `src/storage/eventStore.ts`
- `tests/eventStore.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/eventStore.test.ts`

## Research

- `Node/State.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Node/State.hs`
- `Node/Run.hs (event store hydrate) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Node/Run.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

