# 40-tiny-wallet — TinyWallet: inputs/collateral/change + local tx submit

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #39`

## Task

Port TinyWallet: track the cardano signing key wallet UTxOs from chain sync; select inputs + collateral (ADA-only, distinct), compute change (return collateral correctly), build fee/tx with buildooor (params from LSQ), sign and submit via LocalTxSubmission; handle rollbacks. Tests: goldens on selection/change fixtures; smoke submit one tx on a node when env present.

## Asked vs inferred

- **Asked explicitly:** submitting node txs needs a tiny wallet that survives rollbacks — Haskell hydra-node's TinyWallet is the model.
- **Inferred:** buildooor TxBuilder handles fee/change/exunits; wallet tracks UTxO set from observed chain; no external wallet software needed.
- **Out of scope:** no chain handler wiring changes (39 calls it).

## Acceptance

1. `bun test tests/direct.wallet.test.ts` exits 0: change/collateral/fee outputs equal golden fixtures; rollback removes wallet UTxO; selection fails clean when funds insufficient.
2. signed tx CBOR byte-encodes and passes LocalTxSubmit response mapping from fixture.
3. smoke script submits + observes one self-transfer tx when env present (named skip otherwise).

## Files

- `src/chain/direct/wallet.ts`
- `tests/direct.wallet.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/direct.wallet.test.ts --timeout 60000`

## Research

- `Direct/Wallet.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Direct/Wallet.hs`

## Loaded skills

- `buildooor-tx-building`
- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
