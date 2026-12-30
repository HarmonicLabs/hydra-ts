# CRS load + warm-up measurement (slice 07)

Box: this dev machine (bun 1.5.0, pure-JS `@harmoniclabs/crypto` noble bls12_381, no WASM/FFI).

Measured 2026-12-30 by direct probe (`bun -e`, first call in a fresh process):

| Step | Time |
|---|---|
| `loadCRS()` — read 6.9 MB JSON + hex→bytes for 32768×2 G1 + 65 G2 (compressed) | **153 ms** |
| 200 decompress+recompress G1 checks (every 163rd point) | **199.5 ms** (≈1.0 ms / point) |
| Extrapolated full 32768-point G1 decompress in pure JS | **≈32 s** |

## Decision-relevant facts

- Compressed storage is cheap: loading/holding all points costs ~153 ms and ~ (32768·48·2 + 65·96)
  bytes ≈ 3.2 MB; hex decode is not the bottleneck.
- Per-point pure-JS decompress is **≈1 ms** → decoding the whole 32k basis one point at a time
  would cost ~32 s per warm-up. Any MSM over the full CRS must uncompress in bulk in WASM/FFI
  (or use the compressed-engine directly) — this decides the engine in slice `08-accumulator-core`.
- `checkG1`/`checkG2` (decompress then recompress, byte-compare) are useful as canonical-point
  validators for fixtures; they are slow, so not on a hot path.
