# 07-crs-load — KZG CRS load + warm-up measurement

> One slice = one branch = one PR.

**Status:** done
**Size:** S
**Depends on:** `After #01`

## Task

Load and validate the KZG Common Reference String from contracts/trusted_setup.json: g1_monomial (32768), g1_lagrange (32768), g2_monomial (65), compressed points. Expose loadCRS() and measure warm-up time in Bun; write docs/perf/crs.md. Include the CRS G2 point representation used for createCRSG2Datum.

## Asked vs inferred

- **Asked explicitly:** the accumulator's commitment + pairing checks need the trusted setup in memory.
- **Inferred:** parse once, cache; points as compressed bytes + decompression helpers; must work without 6.9 MB JSON re-read at runtime beyond startup.
- **Out of scope:** no accumulator math (08), no proofs (09).

## Acceptance

1. `bun test tests/crs.test.ts` exits 0 asserting sizes 32768/32768/65 and that the first/last G1 point decompresses.
2. docs/perf/crs.md records measured load+warm-up ms in Bun on this box.

## Files

- `src/accumulator/crs.ts`
- `src/accumulator/crs.test.ts`
- `docs/perf/crs.md`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/crs.test.ts`

## Research

- `trusted setup source (hydra-plutus) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/trusted_setup.json`
- `Accumulator/Commitment.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Accumulator/Commitment.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

**Evidence:** gate `cfa97bd16a62ac2b` · CRS load 153 ms, 1.0 ms/point pure-JS → 32k decompress ≈ 32 s (needs WASM/FFI)
