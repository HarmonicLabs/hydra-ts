# 24-headlogic-close-contest-rollback — HeadLogic: close / contest / rollback rules

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #23`

## Task

Port ClientInput Close, Chain observation Close/Contest, contestation-period logic, Tick/timers, chain rollback and chain synchronisation/snapshot settlement rules; ensure deadline comparisons use slot->ms conversion consistent with the time handle.

## Asked vs inferred

- **Asked explicitly:** L1 settlement safety depends on contestation deadlines and rollbacks being exact.
- **Inferred:** chain inputs carry slot/block headers; rollback truncates ChainHistory; contestation windows from time handle (unit ms).
- **Out of scope:** no fanout planning (25).

## Acceptance

1. `bun test tests/headlogic.closeContest.test.ts` exits 0: ported cases match golden outcomes; contest deadline boundary case (accept at deadline, reject past) asserted.
2. rollback of an observed close/contest restores previous state per rules.
3. no IO in rules.

## Files

- `src/headLogic/closeContest.ts`
- `src/headLogic/chainHistory.ts`
- `tests/headlogic.closeContest.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/headlogic.closeContest.test.ts`

## Research

- `Rules/Chain/Lifecycle.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Chain/Lifecycle.hs`
- `Rules/Chain/Rollback.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Chain/Rollback.hs`
- `Rules/Chain/Synchronisation.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Chain/Synchronisation.hs`

## Loaded skills

- `cardano-l2-kernel-development: slot vs ms validity bounds`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
