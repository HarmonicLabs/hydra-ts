# Frozen wire contracts (`contracts/`)

Vendored from **cardano-scaling/hydra** @ `343292628ec5f2b0c4306e108378cc46b906b525`
(hydra-node **2.5.0**, 2026-12-30). See `contracts/VERSION`; hashes in `contracts/SHA256SUMS`.

| File | Upstream | Why frozen |
|---|---|---|
| `scripts/vHead.plutus`, `mHead.plutus`, `vCRS.plutus` | `hydra-plutus/scripts/` | compiled Plutus V3 validators — script hashes are the on-chain contract (never recompile) |
| `plutus.json` | `hydra-plutus/plutus.json` | Aiken blueprint of the deposit validator (2 validators) |
| `trusted_setup.json` | `hydra-plutus/trusted_setup.json` | KZG CRS for the accumulator: 32,768 G1 / 32,768 Lagrange / 65 G2 compressed points (6.9 MB) |
| `api.yaml`, `common.yaml` | `hydra-node/json-schemas/` | AsyncAPI/JSON schema of the Hydra API (ServerOutput / ClientInput / messages) |
| `networks.json` | `hydra-node/networks.json` (2.5.0 slice) | published script tx ids per network (mainnet/preprod/preview) |
| `golden/ReasonablySized-tx-conway.json` | `hydra-tx/golden/` | 5 QuickCheck Conway-era tx samples (cborHex/txId) |
| `genesis/protocol-parameters-dijkstra.json` | `hydra-tx/genesis/` | Plutus V3 cost model (297 entries) for L2 evaluation |
| `LICENSE` | repo root (Apache-2.0) | attribution for redistribution |

Pinned script hashes (cardano-ledger-ts `Script.fromJson(...).hash`):

- `vHead`: `89b3a80b70c0978c01c6123c6b685cda7adb4540e3693e58c207480b`
- `mHead`: `3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2`
- `vCRS`:  `74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d`

Verify: `bash scripts/fetch-contracts.sh --check` (local SHA256SUMS) or `--fetch` (re-downloads
every artifact from the pinned commit and compares hashes). `tests/contracts.test.ts` locks the
counts, parse and hash constants.

Script description strings still read `hydra-vHead-2.4.1-90-…` / `hydra-mHead-2.4.2-37-…` —
that is what hydra master @ 3432926 ships checked in; the 2.5.0 `networks.json` tx ids are the
published registry. Whether those tx ids reference these exact bytes is settled in slice
`14-script-catalogue` against the on-chain reference UTxO.
