# MEMORY — why, not what

Committed on purpose. The git log says what changed; this says why the other option was rejected, what was already
tried, and which trap this environment hides.

**Append-only.** Add lines. Never rewrite or delete one — a memory that can be edited to fit today's story is worse
than no memory, and the run fails when a line disappears.

Sections: **Decisions** (chosen, with the reason), **Dead ends** (tried, failed, do not retry), **Gotchas**
(environment traps), **Open questions** (unresolved, for a human).


## Decisions
- 2026-12-30 · hydra-ts · full interop is the target, not standalone-only: the TS node must be a drop-in peer for Haskell hydra-node 2.5.0 (network protocol v2, API, published scripts) and a Direct L1 client for cardano-node, Dingo and Gerolamo; standalone-only was the smaller option but needs its own network
- 2026-12-30 · hydra-ts · reuse the compiled Plutus V3 scripts (vHead/mHead/vCRS) rather than porting validators — script hashes are the on-chain contract and recompiling changes nothing
- 2026-12-30 · hydra-ts · upstream reference pinned at cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0); wire formats frozen in contracts/ and conformance/vectors/

## Dead ends


## Gotchas


## Open questions
- 2026-12-30 · hydra-ts · KZG MSM engine (pure noble vs WASM/bun:ffi) unmeasured against the 32,768-point CRS — decide in slice 08 with numbers
- 2026-12-30 · hydra-ts · etcd client path (HTTP gateway /v3/* vs gRPC) — decide in slice 31 spike
- 2026-12-30 · hydra-ts · Dijkstra-era gaps in @harmoniclabs/buildooor and cardano-ledger-ts — confirm in slice 00/37 before tx slices
- 2026-12-31 · hydra-ts · accumulator commitment on pure noble measures 92.6 s at 30,000 elements (57.5 s MSM + 34.9 s schoolbook poly; 169 ms hashing) — exceeds the 10 s/commit threshold: NEEDS-DECISION on WASM/bun:ffi blst MSM + FFT product tree (see docs/perf/accumulator.md)
