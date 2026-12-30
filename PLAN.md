# hydra-ts — Hydra node (Haskell) → standalone TypeScript: Implementation Plan

> **For the harbor loop:** one slice = one branch = one PR. This file is the map; `tasks/NN-*.md`
> are the cards. **Always** run `harbor gate hydra-ts` before the first edit and after the last.

**Goal:** a standalone Bun/TypeScript Hydra node, protocol 2.5.0, that is a drop-in Head peer of
Haskell `hydra-node` and an L1 client of `cardano-node`, Dingo, and Gerolamo (plus Blockfrost).
**Architecture:** pure event-sourced HeadLogic reducer + effect executor; byte-equal wire model;
L2 ledger over `cardano-ledger-ts` + `plutus-machine`; L1 via N2C (Direct) or Blockfrost; etcd v3
network (protocol v2); HTTP+WS API from `api.yaml`; SQLite event store.
**Stack:** Bun 1.5.0 · TypeScript strict · HarmonicLabs packages (see SPEC.md) · compiled Plutus V3
scripts reused (never recompiled) · Haskell hydra 2.5.0 docker as reference oracle only.

**Pinned upstream:** `cardano-scaling/hydra` @ `343292628ec5f2b0c4306e108378cc46b906b525`
(hydra-node 2.5.0, 2026-12-30). All wire contracts frozen in `contracts/` (SPEC.md).

---

## Phase map (46 slices)

| Phase | Slices | Outcome | Est. solo |
|---|---|---|---|
| P0 Day 0 + contracts | 00–03 | repo, gate green, vendored artifacts, reference harness + golden vectors | 4–6 d |
| P1 Wire & crypto | 04–06 | Hydra keys, CBOR envelope codecs, snapshot signing — byte-equal to Haskell | 1.5–2.5 wk |
| P2 KZG accumulator | 07–09 | CRS load, accumulator commitment + membership proofs — golden-equal, perf measured | 2–3 wk |
| P3 L2 ledger | 10–13 | Hydra ledger params, applyTx phase-1 + phase-2 (plutus-machine), golden ledger results | 3–4 wk |
| P4 L1 tx suite (hydra-tx) | 14–20 | script catalogue, Init / Commit draft / Increment / Decrement / Close / Contest / Fanout / Recover, observe | 4–5 wk |
| P5 HeadLogic | 21–26 | state types, open/snapshot, tx/decommit, close/contest/rollback, deposits/fanout, trace conformance | 5–6 wk |
| P6 Persistence + node | 27–29 | SQLite event store + rotation, CLI/config, node loop + outbox | 2 wk |
| P7 Network (etcd) | 30–33 | etcd subprocess, KV client (gateway/gRPC), broadcast v2, auth + peers | 2–3 wk |
| P8 API | 34–36 | HTTP routes, WS event stream, projections + commit draft/decommit | 2 wk |
| P9 L1 chain backends | 37–41 | observation model, N2C client, Direct handlers, TinyWallet, Blockfrost | 4–5 wk |
| P10 Interop e2e + docs | 42–45 | TS↔TS on L1 matrix, TS↔Haskell hydra-node, hydra-tui, runbook | 3 wk |

**Total ≈ 27–37 weeks solo** (~6–9 months); two parallel tracks ~4–5 months; three tracks ~3–4.
HeadLogic (8.9k Haskell lines) and the Chain layer (5.7k) are the two big blocks — run them in
parallel with wire/ledger work where the harbor loop allows.

## Haskell → TS map (inventory; non-test source)

| Haskell (source) | LOC | TS destination | Slices |
|---|---|---|---|
| `hydra-node/src/Hydra/HeadLogic/**` (63 modules: Rules, State, Snapshot, Fanout, Input/Outcome/Program/Interpreter/Workflow) | 8,854 | `src/headLogic/**` | 21–26 |
| `hydra-node/src/Hydra/Chain/**` (Direct Handlers 1,045 / State 891 / Wallet 535 / TimeHandle 123; Blockfrost 840; Offline; ScriptRegistry; Backend) | 5,740 | `src/chain/**` | 14, 37–41 |
| `hydra-node/src/Hydra/API/**` (HTTPServer, WSServer 294, ServerOutput, ClientInput, Projection, WireFormat, Server 437) | 2,291 | `src/api/**` | 34–36 |
| `hydra-node/src/Hydra/Network/**` (Etcd 1,046, Authenticate 99, EtcdBinary 85, Message, Types) | 1,455 | `src/network/**` | 30–33 |
| `hydra-node/src/Hydra/Node/**` (Run, State, Outbox 232, InputQueue 122, HeadLogic, Environment, Config, Options/CLI) | 1,558 (+ Options 1.3k) | `src/node/**`, `src/config/**` | 27–29 |
| `hydra-tx/src/Hydra/Tx/**` (Init, Deposit, Increment, Decrement, Close, Contest, Fanout, Recover, Observe, Snapshot, HeadId, Party, Crypto 341, ScriptRegistry, Accumulator) | 4,744 | `src/tx/**`, `src/crypto/**`, `src/accumulator/**` | 04–09, 14–20 |
| `hydra-node/src/Hydra/Ledger/Cardano.hs` (331) over `cardano-ledger` full `applyTxWithFullValidation` | 331 | `src/ledger/**` (over `cardano-ledger-ts` + gerolamo rules + `plutus-machine`) | 10–13 |
| `hydra-plutus` (PlutusTx/Aiken validators incl. KZG pairing) | 2,746 | **reused compiled** `contracts/*.plutus` — not ported | 14 |
| `hydra-cardano-api` 2,132 · `hydra-prelude` etc. | ~2,200 | folded into `src/wire/**`, `src/crypto/**` | 04–06 |

Haskell test suite (38,015 lines in `hydra-node/test`, 12,452 in `hydra-tx/test`) is the behaviour
oracle: port the *cases*, not the framework.

## Oracle & conformance strategy

Nothing is "done because it runs". Each phase gate states result parity, and resource parity where
it matters (accumulator timing, script exunits/fee, CBOR byte lengths):

- **Tier 0 — golden vectors** (`03`): generated only from the pinned Haskell reference via
  `scripts/ref/` (Docker `ghcr.io/cardano-scaling/hydra-node`, `hydra-tx` CLI, and a small Haskell
  vector dumper built on the hydra libs). Byte equality required for:
  CBOR of `Message`/`Signed`/`Snapshot`, snapshot signing preimage + expected Ed25519 signature,
  API JSON samples validated against `contracts/api.yaml`, accumulator commitment + membership
  proof bytes, ledger apply results. No hand-written "expected" bytes.
- **Tier 1 — differential** (`04–41`): unit tests compare against the generated vectors and the
  vendored `hydra-tx/golden` samples; Haskell test cases ported where the wire form is the subject.
- **Tier 2 — interop** (`42–44`): TS↔TS over each L1 backend (Dingo / Gerolamo / cardano-node via
  Direct, Blockfrost via ryo), then TS↔Haskell `hydra-node` on a real Head, then `hydra-tui`
  driving the TS node through the API.
- **Tier 3 — lifecycle** (`42–44`): open → commit → L2 txs → deposit → increment → decommit →
  decrement → close → contest → fanout → settled; restart + replay from `hydra.db`; L1 rollback.

## Risks (top 6 — watch in every slice)

| # | Risk | Mitigation |
|---|---|---|
| 1 | KZG MSM cost in JS/Bun (32,768-point CRS per commitment; Haskell uses Rust FFI) | measure in `07–08`; WASM/`bun:ffi` engine, noble fallback golden-checked |
| 2 | L2 ledger parity (gerolamo rules are mempool-phase; Hydra needs full `applyTx`) | golden ledger vectors first (`13`); fail loud on any diff; port cardano-ledger rules if needed |
| 3 | Haskell generic CBOR encoding (`cborg-generic-tagged`) exactness | byte-equal goldens before any use (`03`, `05`); no hand-rolled encodings |
| 4 | etcd/gRPC stack in Bun (network protocol v2) | `31` spike: etcd HTTP gateway `/v3/*` with fetch streaming first, `@grpc/grpc-js` fallback |
| 5 | Dijkstra-era gaps in `@harmoniclabs/*` (buildooor / ledger-ts) | confirm in `00`, `37`; pin packages; escalate `needs-decision` with evidence |
| 6 | Docker oracle unavailable in the agent env | ref harness also emits static vectors (`02–03`); e2e needs docker — `blocked-infra` if absent |

## Open questions (human)

- Package name for publication: `@harmoniclabs/hydra-ts` vs plain `hydra-ts` (plan assumes
  `hydra-ts`, rename is free).
- Mainnet e2e with real funds: needs Mike's explicit go; devnet/preprod only otherwise.
- Distribute a bundled etcd 3.6.6 binary (Apache-2.0, ~22 MB) by default with `--use-system-etcd`
  opt-out (plan assumes yes).

## Definition of done

See `GOAL.md` (standing goal): gate green, all `bun test`, typecheck clean, conformance vectors
match, and the e2e harness passes — TS node opens a Head with a Haskell hydra-node peer, drives a
full lifecycle, and settles it via L1 (Dingo, Gerolamo, cardano-node direct + Blockfrost).
