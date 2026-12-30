# 06-snapshot-signatures — Snapshot signable representation + signing

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #05`

## Task

Port the snapshot signed representation (hydra-tx Snapshot.hs getSignableRepresentation: headId, version, number, accumulator hashes etc. exactly per vector) and signing/verification of snapshots including AckSn.signed. Golden: signature bytes equal conformance/vectors/snapshot-sig*.json.

## Asked vs inferred

- **Asked explicitly:** parties confirm snapshots by signing — this is the confirmation primitive.
- **Inferred:** use the same encoding primitives as slice 05; signing uses slice 04 keys.
- **Out of scope:** no HeadLogic rule application (22).

## Acceptance

1. `bun test tests/snapshotSignature.test.ts` exits 0; produced signature equals Haskell golden.
2. verification rejects a mutated snapshot/version and accepts the valid case.
3. signable bytes are printed/asserted length-equal to the vector.

## Files

- `src/crypto/snapshotSignature.ts`
- `src/crypto/snapshotSignature.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/snapshotSignature.test.ts`

## Research

- `Tx/Snapshot.hs (getSignableRepresentation) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Snapshot.hs`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
