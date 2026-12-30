# 18-tx-close-contest — Close + Contest tx builders

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #17`

## Task

Port Hydra Close and Contest tx builders with snapshot/accumulator datums and redeemer fields; multi-snapshot contesting (snapshot number/version); golden datum/redeemer CBOR; exunits equal to golden.

## Asked vs inferred

- **Asked explicitly:** closing and contesting are how L1 settles the latest agreed snapshot.
- **Inferred:** Close uses the latest confirmed snapshot accumulator; Contest takes a newer signed snapshot than the closed one.
- **Out of scope:** no fanout (19).

## Acceptance

1. `bun test tests/tx.close-contest.test.ts` exits 0 with datum/redeemer CBOR equal golden and exunits equal golden.
2. contest with an older snapshot number fails with a named error.
3. close tx builds with buildooor on fixture UTxO.

## Files

- `src/tx/close.ts`
- `src/tx/contest.ts`
- `tests/tx.close-contest.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/tx.close-contest.test.ts --timeout 60000`

## Research

- `hydra-tx Close.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Close.hs`
- `hydra-tx Contest.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Contest.hs`
- `Contract Head.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/src/Hydra/Contract/Head.hs`

## Loaded skills

- `buildooor-tx-building`
- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
