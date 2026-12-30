# 03-golden-vectors — Golden vector corpus + vectors:check

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #02`

## Task

Generate the frozen golden vector corpus in conformance/vectors/ using scripts/ref: Message/Signed CBOR, snapshot signing preimages + Ed25519 signatures, Snapshot/HeadId/Party encodings, API JSON samples per ServerOutput/ClientInput type validated against contracts/api.yaml, accumulator commitments + membership proofs for fixed UTxO sets, ledger apply results. Add conformance/vectors.test.ts verifying vector files' integrity and `bun run vectors:check` script (package.json) as the standing check; add conformance/vectors/SHA256SUMS.

## Asked vs inferred

- **Asked explicitly:** freeze byte-level answers before writing the code that must match them.
- **Inferred:** any later slice compares its output against these vectors; vectors never change afterwards (POLICY protects them).
- **Out of scope:** do not change contracts/; no implementation code.

## Acceptance

1. `bun run vectors:check` exits 0 (parses each vector file, validates API samples against api.yaml, verifies SHA256SUMS).
2. `sha256sum -c conformance/vectors/SHA256SUMS` exits 0.
3. Each vector file records its generator (ref harness command) and the pinned Haskell commit in conformance/vectors/README.md.

## Files

- `conformance/vectors/**`
- `conformance/vectors.test.ts`
- `docs/vectors.md`
- `package.json`

Must not touch: contracts/**, src/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `vectors: bun run vectors:check`

## Decisions for the human

If a vector class cannot be generated (e.g. docker pull fails), mark needs-decision with the exact missing input; never hand-write expected bytes.
