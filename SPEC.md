# SPEC — hydra-ts: standalone Hydra node in TypeScript

**Status:** frozen 2026-12-30. This file stops the stack decision being a conversation.
Changing it needs a slice and Mike's sign-off (edit PLAN.md first, then here).

## Mission

One standalone TypeScript binary, `hydra-ts`, that runs the full coordinated Hydra Head
protocol as a 1:1 peer of Haskell `hydra-node` **2.5.0** (upstream `cardano-scaling/hydra`
@ `343292628ec5f2b0c4306e108378cc46b906b525`, 2026-12-30) and needs no Haskell runtime:

- joins a Head together with Haskell `hydra-node` peers (network protocol version 2);
- speaks the same client API (HTTP + WebSocket JSON, `api.yaml`) so `hydra-tui` and
  `@meshsdk/hydra` clients work unchanged;
- uses the same compiled on-chain scripts (the published `hydra-scripts-tx-id` per network),
  so Haskell and TS parties can share one Head;
- talks to L1 through standard interfaces that work with Haskell `cardano-node` **and**
  alternative Cardano clients — **Dingo** and **Gerolamo** over Direct N2C, plus any
  Blockfrost-compatible API (hosted or self-hosted `blockfrost-backend-ryo`, any node + db-sync);
- is Conway **and** Dijkstra ready on L1 (upstream master carries Heads across the
  Conway→Dijkstra hard fork while keeping Conway tx rules on L2).

## Interop matrix (all must pass; WP10)

| Counterpart | Role | Adapter |
|---|---|---|
| Haskell `hydra-node` 2.5.0 | Hydra peer | etcd v3 / protocol v2 + Ed25519 signed CBOR messages |
| `hydra-tui` 2.5.0 | API client | JSON/WS wire format from `contracts/api.yaml` |
| `cardano-node` (Haskell) | L1 | Direct N2C: LocalChainSync, LocalTxSubmission, LocalStateQuery |
| Dingo (blinklabs) | L1 | same N2C (Dingo serves NtC listeners via gouroboros) |
| Gerolamo | L1 | same N2C (LocalChainSyncHost / LocalTxSubmitHost / LocalStateQueryHost) |
| Blockfrost API / `blockfrost-backend-ryo` | L1 | Blockfrost backend (`--blockfrost`, `--blockfrost-url`) |

## Stack (frozen)

- Bun 1.5.x, TypeScript strict, ESM, `@types/bun`; tests `bun test`; typecheck
  `bun x tsc --noEmit -p tsconfig.json`. `tsconfig` `"types": ["bun"]`.
- HarmonicLabs libraries, pinned in `package.json` at slice 00:
  - `@harmoniclabs/cardano-ledger-ts` — ledger types, era decoding (incl. Dijkstra)
  - `@harmoniclabs/buildooor` — L1 tx construction / coin selection / evaluation
  - `@harmoniclabs/plutus-machine` — CEK for phase-2 script evaluation
  - `@harmoniclabs/plutus-data` — datums and redeemers
  - `@harmoniclabs/cbor` — raw CBOR codecs
  - `@harmoniclabs/crypto` — ed25519, blake2b, bls12_381 primitives (no MSM exported)
  - `@harmoniclabs/ouroboros-miniprotocols-ts` — N2C clients (LocalChainSync mini-protocol 5,
    LocalTxSubmitClient, LocalStateQueryClient, LocalTxMonitorClient) + handshake/mux
  - Gerolamo `consensus/rules` (`evaluateTxRules`, plutusJob) — phase-1 rule source to reuse/port
- Node I/O: `bun:sqlite` (hydra.db event store), `Bun.serve` + WebSocket for the API,
  `fetch`/HTTP for Blockfrost and the etcd gateway, `node:child_process` for etcd.
- Crypto: BLS12-381 G1 MSM for the KZG accumulator through a WASM/`bun:ffi` engine chosen by
  slice 08; a pure-TS (noble) path stays as fallback and must match golden commitments.
- Nothing Haskell at runtime. Haskell is only the reference oracle: docker image
  `ghcr.io/cardano-scaling/hydra-node` + `hydra-tx` CLI, used to generate vectors and for e2e.

## Wire contracts (frozen; vendored in `contracts/`, SHA-pinned in `contracts/SHA256SUMS`)

- `contracts/api.yaml` (149 KB) + `contracts/common.yaml` — Hydra API JSON schema.
- `contracts/vHead.plutus`, `contracts/mHead.plutus`, `contracts/vCRS.plutus` + `plutus.json`
  — compiled Plutus V3 scripts. Script hashes are the on-chain contract: **reuse the compiled
  artifacts, never recompile**.
- `contracts/trusted_setup.json` — KZG CRS: 32,768 G1 + 65 G2 points (6.9 MB).
- `contracts/networks.json` — published script tx ids. 2.5.0:
  - mainnet `bea2540ae861a095e9a15fe51ad053a5d89473803aa1e74d65cd4cfa159001f5,8b16ab1b78f080ebf294ae93a48d73a4456afcc7ab21d6d43ef6e09399ff58bd`
  - preprod `55d502f0a4cb56188e2144251dd1e7af101401e2c8696114fa0bd37da5379d73,0b524a045158ae47bd6d5db3ff2ae0b5137e680f55a3042f35ca9232c56842c1`
  - preview `f968e0ee280fe2fdcc53de74aa157f22279618dd2cc81acf77813a14350c3039,65041c065c296230848a380ff75bb3be87794e72e27fe54ca037518f585a2e3a`
- `contracts/golden/` — `hydra-tx/golden` samples + generated reference vectors in
  `conformance/vectors/` (CBOR/signatures/JSON/commitments/proofs/ledger results).
- Constants: network protocol version **2**; etcd keys `msg-<host>`, `alive-<host>`,
  `version`; etcd client port = `2379 + (listenPort − 5001)`; accumulator max **32767**;
  deployed fanout batch size **29**.

## Architecture (mirrors hydra-node; module map is in PLAN.md)

- HeadLogic is a pure event-sourced reducer: `Input → Outcome(Effects) → StateEvent`, state
  persisted and replayed. No IO in rules.
- Node wiring: input queue, effect executor/outbox (network broadcast, chain submit, API
  outputs), timeouts, API transaction timeout, event store (SQLite + rotation).
- Wire model and crypto (Hydra Ed25519 keys, CBOR envelopes, snapshot signing preimage) are
  byte-equal to Haskell, proven by golden vectors before any use.
- L2 ledger = Conway ledger rules with Hydra ledger parameters (fees zeroed, staking/governance
  outside the head) applied per tx; scripts evaluated by `plutus-machine`.
- Asynchronous API and event stream replay are event-sourced from the same store.

## CLI compatibility

Same 39 flags as hydra-node 2.5.0: `--listen --advertise --peer --node-id --api-host --api-port
--hydra-signing-key --hydra-verification-key --cardano-signing-key --cardano-verification-key
--ledger-protocol-parameters --ledger-genesis --hydra-scripts-tx-id --hydra-script-catalogue
--contestation-period --deposit-period --deposit-activation --persistence-dir
--persistence-rotate-after --network --testnet-magic --mainnet --node-socket --blockfrost
--blockfrost-url --use-system-etcd --monitoring-host --monitoring-port --tls-cert --tls-key
--api-transaction-timeout --unsynced-period --start-chain-from --initial-utxo
--offline-head-seed --output-file --config --quiet --version` (full table in `docs/flags.md`).

## Non-goals (v1)

- No port of `hydra-tui`, `hydraw`, `head-state-viewer`, `hydra-cluster`: the Haskell binaries
  are the client/test oracles only.
- No multi-head per node, relay/mesh, optimistic closure; single Head per node like 2.5.0.
- No recompiling validators in Pebble/UPLC; compiled scripts are reused.
- No reimplementation of the L1 consensus or block production.
