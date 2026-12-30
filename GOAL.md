GOAL: Standalone TypeScript (Bun) Hydra node, protocol 2.5.0, that opens, confirms, closes, contests, fans out and settles a Head as a drop-in peer of Haskell hydra-node, with L1 chain backends that work against cardano-node, Dingo and Gerolamo (Direct N2C) and any Blockfrost-compatible API, and the same JSON/WS client API.

Measured context (cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525, hydra-node 2.5.0, 2026-12-30):
- 24,396 Haskell src lines: HeadLogic 8,854 (63 modules), Chain 5,740 (Direct 2.6k, Blockfrost 840), API 2,291, Network 1,455, Node 1,558, Options/CLI ~1.3k; + 38,015 test lines; hydra-tx 4,744; hydra-plutus 2,746 (compiled scripts reused, never recompiled).
- Network is etcd v3 (embedded etcd 3.6.6, protocol version 2): keys msg-<host>/alive-<host>/version, client port 2379 + listenPort - 5001, Ed25519-signed CBOR messages.
- L2 ledger = cardano-ledger applyTxWithFullValidation (Conway), fee-less Hydra ledger params; accumulator = KZG BLS12-381 over a 32,768-point CRS (6.9 MB trusted_setup.json), max 32767, fanout batch 29; Haskell calls rust-accumulator FFI.
- L1: Direct N2C (LocalChainSync 5, LocalTxSubmission, LocalStateQuery) or Blockfrost; scripts published per release (networks.json 2.5.0 mainnet/preprod/preview).
- TS assets: @harmoniclabs/ouroboros-miniprotocols-ts has N2C clients (LocalChainSync id 5, LocalTxSubmitClient, LocalStateQueryClient, LocalTxMonitorClient); gerolamo consensus/rules (evaluateTxRules, plutusJob); buildooor 0.3.0 + cardano-ledger-ts (dijkstra era); @harmoniclabs/crypto bls12_381 primitives (no MSM). Dingo serves NtC listeners; Gerolamo serves N2C hosts.

Steps:
1. P0 (slices 00-03): greenfield skeleton + gate hydra-ts, vendor pinned contracts, reference harness, golden vectors.
2. P1-P2 (04-09): Hydra keys, CBOR wire model, snapshot signing, KZG CRS / accumulator / membership proofs.
3. P3-P4 (10-20): L2 applyTx phase-1/2, Hydra L1 tx suite + observe.
4. P5-P6 (21-29): HeadLogic reducer + trace conformance, SQLite event store, CLI/config, node loop + outbox.
5. P7-P9 (30-41): etcd network v2, HTTP/WS API + projections, chain observation, N2C client, Direct handlers + TinyWallet, Blockfrost.
6. P10 (42-45): interop e2e — two TS nodes over the L1 matrix, TS + Haskell hydra-node Head, existing API client, runbook.

Standing orders: harbor gate hydra-ts before the first edit and after the last; evidence only (command + digest); never edit recipes, golden vectors, contracts or SPEC/PLAN to make a gate pass; commit per slice with the gate digest; no push/merge without Mike's go; no mainnet funds without explicit confirmation; every wire byte proven against Haskell-generated goldens before use; no invented vectors.

DONE WHEN: gate green, full test suite + typecheck clean, conformance vectors match, and the e2e harness runs the full Head lifecycle with a Haskell hydra-node peer and across the L1 backend matrix.

CHECK: harbor gate hydra-ts
CHECK: bun x tsc --noEmit -p tsconfig.json
CHECK: bun test
CHECK: bun run vectors:check
CHECK: bun run e2e:haskell
CHECK: bun run e2e:l1-matrix
