# 08-accumulator-core — KZG set accumulator: build, delta, commitment bytes

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #07`

## Task

Port the hydra accumulator (hydra-tx Accumulator Core/Commitment): canonical element bytes for a UTxO output, build from UTxO list, apply UTxO delta (add/remove), compute the compressed G1 commitment (MSM over the CRS) and its blake2b-256 hash; accumulator max 32767; reject over-size. Match golden commitment bytes in conformance/vectors/acc*.json. Measure MSM cost at a 30k-point set and record engine choice (noble pure TS vs WASM/bun:ffi) in docs/perf/accumulator.md — if noble exceeds 10 s/commit mark needs-decision.

## Asked vs inferred

- **Asked explicitly:** snapshots commit to the UTxO set through this accumulator — every snapshot/close/fanout proof rides on it.
- **Inferred:** start with @harmoniclabs/crypto bls12_381 primitives; bit-exactness is the gate, speed second.
- **Out of scope:** no membership proof (09); no on-chain datum (later tx builder 19).

## Acceptance

1. `bun test tests/accumulator.test.ts` exits 0 with commitment bytes equal to every golden vector.
2. applyUTxODelta(add/remove) matches rebuilt-from-scratch commitment for the same UTxO set.
3. over-size (>32767) throws AccumulatorTooLarge; docs/perf/accumulator.md records the measured ms + engine decision.

## Files

- `src/accumulator/accumulator.ts`
- `src/accumulator/msm.ts`
- `src/accumulator/element.ts`
- `tests/accumulator.test.ts`
- `docs/perf/accumulator.md`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/accumulator.test.ts --timeout 120000`

## Research

- `Accumulator/Core.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Accumulator/Core.hs`
- `Accumulator/Commitment.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Accumulator/Commitment.hs`
- `rust-accumulator = https://raw.githubusercontent.com/cardano-scaling/rust-accumulator/main/README.md`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

**Evidence:** gate `61bc993d9f9f6ceb` · 11 tests pass (hydra-tx golden commitments 0/1/3/100/1000 elements byte-equal — the values slice 03 will freeze in `conformance/vectors/acc*.json`; UTxO element vectors; delta = fresh build; oversize AccumulatorTooLarge) · 30k commit 92.6 s pure noble (57.5 s MSM + 34.9 s poly + 169 ms hash) → **NEEDS-DECISION** on WASM/bun:ffi blst MSM + FFT product tree (`docs/perf/accumulator.md`)
