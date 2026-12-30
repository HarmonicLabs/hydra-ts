# 39-direct-handlers — Direct backend handlers: registry, observe, submit, wait-for-inclusion

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #38`

## Task

Port Direct chain handlers: resolve the Hydra script registry from --hydra-scripts-tx-id (or --hydra-script-catalogue) via LSQ + ChainSync at the registry point; wire chain sync observer -> ChainInput; submit node-built L1 txs (from 15-19) with LocalTxSubmission and follow inclusion/rollback; time handle (slot->ms) and unsynced period; synchronization on startup; expose ChainComponent interface to node loop (29). Tests over recorded fixtures; live smoke one node.

## Asked vs inferred

- **Asked explicitly:** the node must post Init/Close/Contest/Fanout/Recover/etc. and observe the outcome from any L1 node.
- **Inferred:** port of Handlers/State + TimeHandle over our N2C + observation layers; Blockfrost alternative comes at 41.
- **Out of scope:** no wallet coin selection (40).

## Acceptance

1. `bun test tests/direct.handlers.test.ts` exits 0 on recorded chain fixtures: submit flow maps to lsLocalTxSubmit messages; observe flow emits ChainInput; wait-for-inclusion resolves on observed block and timeout on rollback.
2. script registry resolution finds head+crs refs from a fixture UTxO set with published ids.
3. `bash scripts/n2c-smoke.sh --handlers` drives one real node when socket env set; otherwise documented skip.

## Files

- `src/chain/direct/handlers.ts`
- `src/chain/direct/timeHandle.ts`
- `src/chain/direct/registry.ts`
- `tests/direct.handlers.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/direct.handlers.test.ts --timeout 60000`

## Research

- `Direct/Handlers.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Direct/Handlers.hs`
- `Direct/State.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Direct/State.hs`

## Loaded skills

- `gerolamo-node-orientation`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
