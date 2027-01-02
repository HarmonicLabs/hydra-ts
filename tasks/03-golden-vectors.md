# 03-golden-vectors — Golden vector corpus + vectors:check

> One slice = one branch = one PR.

**Status:** done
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

> review-reject 2026-12-31T09:07:52.269Z — Scope: clean. Only conformance/vectors/** (incl. generate.ts, README.md, SHA256SUMS), conformance/vectors.test.ts, docs/vectors.md and package.json change; plus MEMORY.md decision lines (repo convention). No src/** or contracts/** edits. Gate re-run: `harbor gate hydra-ts --repo .` PASS digest 670d83233201bfde; `bun run vectors:check` exit 0 (7 pass / 441 expects); `sha256sum -c conformance/vectors/SHA256SUMS` exit 0; `bun x tsc --noEmit` exit 0. Generator is reproducible (`bun conformance/vectors/generate.ts` rewrites zero diffs).; not retried until a human resets the status
