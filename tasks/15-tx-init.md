# 15-tx-init — L1 Init tx builder + HeadId

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #12`

## Task

Port hydra-tx Init: build the Init transaction with buildooor — reference inputs for the head and CRS scripts (from the script registry), head token mint/params (mHead policy, Apply), initial datum, output at the Hydra head address, fees/change from a wallet. Also compute HeadId from the Init tx / seed. Datum, redeemer and policy CBOR must byte-equal golden vectors; exUnits evaluated equal to golden.

## Asked vs inferred

- **Asked explicitly:** the Head starts on L1 with Init; byte-identical datum/redeemer layout is the contract.
- **Inferred:** use buildooor + plutus-data; pparams come from slice 10; KZG G2 CRS datum from 09.
- **Out of scope:** no submission (chain layer); no Commit (16).

## Acceptance

1. `bun test tests/tx.init.test.ts` exits 0: datum/redeemer/policy CBOR equals golden; script hashes match 14.
2. Init tx builds on a synthetic UTxO set (buildooor) and its bodysize/exunits equal golden or are reported.
3. headId derivation equals golden for the fixture.

## Files

- `src/tx/init.ts`
- `src/tx/headId.ts`
- `src/tx/params.ts`
- `tests/tx.init.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/tx.init.test.ts --timeout 60000`

## Research

- `hydra-tx Init.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Init.hs`
- `hydra-tx HeadId.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/HeadId.hs`
- `Contract HeadTokens.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/src/Hydra/Contract/HeadTokens.hs`

## Loaded skills

- `buildooor-tx-building: buildooor tx construction recipe`
- `cardano-l2-kernel-development: buildooor script params/inputs pitfalls`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

