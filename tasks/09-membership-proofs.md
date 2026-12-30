# 09-membership-proofs — Membership proofs + CRS G2 datum for partial fanout

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #08`

## Task

Port createMembershipProof (polynomial commitment over G1 for the remaining elements: getPolyCommitOverG1 semantics) and createCRSG2Datum (G2 compressed points list inline datum). Match golden proof bytes in conformance/vectors/proofs*.json; verify the pairing identity e(commitment, g2) = e(proof, P_S(tau)*g2) with @harmoniclabs/crypto finalVerify in the test; reject subset elements absent from the accumulator.

## Asked vs inferred

- **Asked explicitly:** partial fanout proves a subset belongs to the confirmed snapshot on-chain.
- **Inferred:** golden proof points are produced by the ref harness with the rust-accumulator; local math must match bit-for-bit.
- **Out of scope:** no Fanout tx (19).

## Acceptance

1. `bun test tests/membership.test.ts` exits 0 with proof bytes equal to golden and pairing verification true.
2. missing-element subset returns a typed error; datum CBOR equals golden createCRSG2Datum bytes.
3. test asserts pairing identity holds for the golden case.

## Files

- `src/accumulator/proof.ts`
- `src/accumulator/g2Datum.ts`
- `tests/membership.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/membership.test.ts --timeout 120000`

## Research

- `hydra-tx Accumulator.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Accumulator.hs`
- `Contract CRS.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/src/Hydra/Contract/CRS.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
