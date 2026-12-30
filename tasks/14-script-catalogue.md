# 14-script-catalogue — Hydra script catalogue + script hashes

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #03`

## Task

Implement HydraScriptCatalogue: compute the script hashes of the vendored vHead/mHead/vCRS scripts with cardano-ledger-ts (Plutus V3 blake2b-224 of 0x03||CBOR(bytes) or library helper), and build ScriptRegistry resolution (head/crs references from a UTxO set). Compare hashes with golden scripts.json and assert the vendored artifacts match the published 2.5.0 script registry ids in contracts/networks.json.

## Asked vs inferred

- **Asked explicitly:** on-chain Head address/script identity must equal Haskell's (same scripts, same hashes).
- **Inferred:** hash computation is what buildooor/cardano-ledger-ts provides; don't recompile scripts.
- **Out of scope:** no tx building (15).

## Acceptance

1. `bun test tests/scriptCatalogue.test.ts` exits 0 with the three script hashes equal to golden vectors and consistent with networks.json 2.5.0 published ids.
2. newScriptRegistry(utxo with reference scripts) resolves headReference + crsReference or fails with a named missing script.

## Files

- `src/tx/scriptCatalogue.ts`
- `src/tx/scriptRegistry.ts`
- `tests/scriptCatalogue.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/scriptCatalogue.test.ts`

## Research

- `hydra-tx ScriptRegistry.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/ScriptRegistry.hs`
- `hydra-tx ScriptRegistry (catalogue) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/ScriptRegistry.hs`
- `hydra-plutus scripts = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/scripts/vHead.plutus`

## Loaded skills

- `cardano-l2-kernel-development: script hash trap (blake2b_224 of 0x03||CBOR(bytes))`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
