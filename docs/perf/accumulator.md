# Accumulator commitment cost (slice 08)

Box: this dev machine (bun 1.5.0, pure-JS `@harmoniclabs/crypto` 0.3.2 noble bls12_381, no WASM/FFI).

Measured 2026-12-31 by direct probe (`bun -e` against `src/accumulator/msm.ts` + `crs.ts`), cold process:

Set: 30,000 distinct 32-byte elements — a sparse-UTxO shape, 30,001 monomial G1 CRS points.

| Step | Time |
|---:|---:|
| roots — 30,000 × `blake2b_224` + big-endian integer | 169 ms |
| `polyFromRoots` — schoolbook product of (x + root), O(n²) | 34.9 s |
| `msmG1` — 30,001 decompress + scalarMul + add + compress | 57.5 s |
| **`computeG1CommitmentBytes`** | **92.6 s** |

Per-primitive rates measured separately: decompress 0.44 ms/point warm (1.63 ms first call), scalarMul
1.35 ms, add 0.007 ms, compress 0.33 ms. MSM is therefore ≈13 s decompress + ≈41 s scalarMul warm.
Extrapolated to the 32,767-element cap: ≈41 s poly + ≈63 s MSM ≈ 104 s/commit.

## Engine decision — NEEDS-DECISION

Pure noble exceeds the 10 s/commit threshold at 30k elements (92.6 s, ≈9×), so production sizes need an
engine decision before fanout/contest snapshots run full-size:

- Slice 08 keeps noble as the reference engine: byte-exact against every hydra-tx golden vector and
  1000 elements in 1.9 s (the unit gate stays well inside its timeout).
- Next engine: WASM or `bun:ffi` blst MSM (blst source under `~/.cargo/registry/.../blst-0.3.17/blst/src`,
  a static `~/.local/lib/libblst.a` is present but no shared build) — replaces ≈58 s MSM.
- Also replace `polyFromRoots` schoolbook with an FFT product tree (rust-accumulator's
  `get_coeff_from_roots`) — removes the ≈35 s quadratic term.
- Decompressed CRS points could be cached per process (one-time 32768 × 0.44 ms ≈ 15 s warm-up).
