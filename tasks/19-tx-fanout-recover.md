# 19-tx-fanout-recover — Fanout / PartialFanout + Recover tx builders

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #18`

## Task

Port Fanout (full), PartialFanout (with KZG membership proof + CRS G2 datum from 09), and Recover (recover a commit deposit before deadline) tx builders. Golden datum/redeemer/proof CBOR; exunits equal golden; partial fanout output selection obeys fanout batch size 29.

## Asked vs inferred

- **Asked explicitly:** value leaves the head through fanout; recover rescues stuck commits.
- **Inferred:** full fanout one tx fits a single output set; partial uses membership proofs; recovered commit returns to L1 address.
- **Out of scope:** no fanout planning rules (25).

## Acceptance

1. `bun test tests/tx.fanout-recover.test.ts` exits 0: datum/redeemer/proof bytes equal golden; exunits equal golden.
2. partial fanout > batch 29 splits or errors with named limit per golden case.
3. recover builds and consumes the deposit/commit correctly on fixture UTxO.

## Files

- `src/tx/fanout.ts`
- `src/tx/recover.ts`
- `tests/tx.fanout-recover.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/tx.fanout-recover.test.ts --timeout 60000`

## Research

- `hydra-tx Fanout.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Fanout.hs`
- `hydra-tx Recover.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Recover.hs`
- `Contract Head.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/src/Hydra/Contract/Head.hs`

## Loaded skills

- `buildooor-tx-building`
- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
