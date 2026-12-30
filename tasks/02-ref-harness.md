# 02-ref-harness — Haskell reference harness (docker) for vectors

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #01`

## Task

Build scripts/ref/ — a Docker-driven reference harness against the pinned Haskell hydra 2.5.0 artifacts. It must be able to (a) run the hydrated haskell tools (ghcr.io/cardano-scaling/hydra-node image; hydra-tx CLI / hydra-node binary) and (b) emit reference vectors either from a small Haskell dumper built against the hydra libs at the pinned commit or by harvesting hard-coded golden values from the upstream test sources. Document chosen method and commands in docs/ref-harness.md; `bash scripts/ref/run.sh --selftest` must prove the harness end-to-end.

## Asked vs inferred

- **Asked explicitly:** a deterministic oracle for every wire format (CBOR, signatures, JSON, commitments, ledger).
- **Inferred:** docker is available in the operator env; nix is not (fallback paths documented); the harness is a dev tool, never a runtime dependency.
- **Out of scope:** no product code; don't modify contracts/.

## Acceptance

1. `bash scripts/ref/run.sh --selftest` exits 0 and writes at least one deterministic reference vector file under conformance/vectors/.
2. Running it twice yields identical bytes (`diff` of two runs is empty).
3. docs/ref-harness.md names the exact image tag / commit and the method for each vector class it can emit.

## Files

- `scripts/ref/**`
- `docs/ref-harness.md`
- `conformance/vectors/**`

Must not touch: contracts/**, src/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `ref: bash scripts/ref/run.sh --selftest`

## Research

- `hydra-node.cabal (exes/library) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/hydra-node.cabal`
- `hydra-tx.cabal = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/hydra-tx.cabal`

## Loaded skills

- `cardano-l2-kernel-development: deterministic-script/twice-run-diff discipline`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
