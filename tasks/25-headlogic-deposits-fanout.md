# 25-headlogic-deposits-fanout — HeadLogic: deposits + fanout / settlement rules

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #24`

## Task

Port deposits (deposit period / deposit activation / chain observation of deposit), Fanout and PartialFanout request rules, fanout planning/selection/settlement steps, and Recover rules. This includes fanout progress state and final HeadIsFinalized determination.

## Asked vs inferred

- **Asked explicitly:** deposits add funds; fanout returns them after contestation.
- **Inferred:** fanout planner reuses slice 19 tx builders + accumulator proof; settlement detection via observed chain state.
- **Out of scope:** no e2e (43).

## Acceptance

1. `bun test tests/headlogic.depositsFanout.test.ts` exits 0: ported Haskell cases match golden outcomes incl. deposit deadline + fanout progress steps.
2. partial fanout selection obeys batch size 29 per golden fixture.

## Files

- `src/headLogic/depositsFanout.ts`
- `tests/headlogic.depositsFanout.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/headlogic.depositsFanout.test.ts`

## Research

- `Rules/Chain/Deposits.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Chain/Deposits.hs`
- `Rules/Chain/Fanout.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Chain/Fanout.hs`
- `Fanout/Plan.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Fanout/Plan.hs`
- `Rules/Chain/Settlement.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Chain/Settlement.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
