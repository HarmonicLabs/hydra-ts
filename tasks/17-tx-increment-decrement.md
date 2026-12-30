# 17-tx-increment-decrement — Increment + Decrement tx builders

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #16`

## Task

Port Hydra Increment (fold matured deposits into the open head, consume deposit UTxOs) and Decrement (decommit output(s) to L1) tx builders. Golden datum/redeemer CBOR; buildooor tx on fixture UTxO with exunits equal to golden.

## Asked vs inferred

- **Asked explicitly:** deposit maturation and decommit are the L1 legs of value moving in/out of the head.
- **Inferred:** increments consume observed deposit outputs; decrement pays the decommit output at its L1 address; deadlines carried in datums.
- **Out of scope:** no deposit observation (20); no deposit creation tx (client-side).

## Acceptance

1. `bun test tests/tx.increment-decrement.test.ts` exits 0: datums/redeemers equal golden, builds + exunits match golden fixtures.
2. deposit deadline/period fields equal golden for the fixture.
3. decrement output value/address equal golden.

## Files

- `src/tx/increment.ts`
- `src/tx/decrement.ts`
- `tests/tx.increment-decrement.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/tx.increment-decrement.test.ts --timeout 60000`

## Research

- `hydra-tx Increment.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Increment.hs`
- `hydra-tx Decrement.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Decrement.hs`

## Loaded skills

- `buildooor-tx-building`
- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
