# 04-hydra-keys — Hydra keys: parse, sign, verify, Party

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #03`

## Task

Implement Hydra key handling: parse the cardano text-envelope signing key / verification key files used for Hydra identities (hydra-signing-key, hydra-verification-key), Ed25519 sign/verify, Party derivation (party = vkey/hash per hydra-tx), and test-only deterministic key generation. Match golden signature vectors from conformance/vectors/keys*.json.

## Asked vs inferred

- **Asked explicitly:** the node's identity + message/snapshot signing foundation.
- **Inferred:** same key file format as Haskell hydra-node expects (text envelope JSON, cborHex) — reuse @harmoniclabs/crypto ed25519.
- **Out of scope:** no network envelope, no snapshot preimage (slice 05/06).

## Acceptance

1. `bun test tests/hydraKeys.test.ts` exits 0; signature bytes equal conformance/vectors/keys signatures.
2. test rejects malformed envelope JSON and a wrong-length key with clear errors.
3. Party for a fixture key equals the vector's party value.

## Files

- `src/crypto/hydraKeys.ts`
- `src/crypto/hydraKeys.test.ts`
- `tests/fixtures/**`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/hydraKeys.test.ts`

## Research

- `hydra-tx Crypto/Signature.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Crypto/Signature.hs`
- `hydra-tx Party.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Party.hs`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
