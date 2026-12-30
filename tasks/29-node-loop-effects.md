# 29-node-loop-effects — Node wiring: input queue, outbox/effects executor, timeouts

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #28`

## Task

Wire the node loop: input queue (bounded), event source replay + hydration, interpreter Effects executed through Outbox: network broadcasts, chain submissions, API ServerOutput emissions, persistence; api-transaction-timeout, unsynced-period, tick timers, stats. Tests drive a scripted scenario with stub network/chain and assert emitted effects + persisted events order; restart/replay resumes with identical state.

## Asked vs inferred

- **Asked explicitly:** glue the pure reducer to IO exactly like hydra-node's Run wiring.
- **Inferred:** stubs allow deterministic ordering; real adapters land in network/API/chain slices.
- **Out of scope:** no real network/API/chain yet.

## Acceptance

1. `bun test tests/node.loop.test.ts` exits 0: scripted input trace yields expected ordered effects; timeout drops pending API tx per rule; restart replays state.
2. outbox failure does not lose persisted StateEvent (order asserted).
3. no circular import / no reduction in effect count vs golden scenario.

## Files

- `src/node/node.ts`
- `src/node/outbox.ts`
- `src/node/loop.ts`
- `src/node/inputQueue.ts`
- `tests/node.loop.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/node.loop.test.ts`

## Research

- `Node/Run.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Node/Run.hs`
- `Outbox.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Node/Outbox.hs`
- `InputQueue.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Node/InputQueue.hs`
- `Node.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Node.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
