# 10-ledger-params — Hydra L2 ledger parameters + environment

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #03`

## Task

Load Hydra ledger protocol parameters JSON (Conway/Dijkstra era forms), map to ledger-ts protocol parameter fields and build the Hydra ledger environment: fees zeroed / Hydra adjustments (per hydra-node newLedgerEnv), deposit/stake handling excluded. Compare every mapped field against a golden vector produced from hydra-node's conversion for the vendored protocol-parameters-dijkstra.json (param names, units).

## Asked vs inferred

- **Asked explicitly:** the L2 ledger runs cardano-ledger rules with Hydra-specific parameters.
- **Inferred:** reuse cardano-l2 skill param naming table (min_fee_a->txFeePerByte etc.) where cardano-ledger-ts expects the same names.
- **Out of scope:** no applyTx (11).

## Acceptance

1. `bun test tests/ledgerParams.test.ts` exits 0 asserting the mapped params equal golden values for every field.
2. a malformed param file fails with the field name in the error.
3. documented Hydra deltas (zero fees etc.) in src/ledger/params.ts comments referencing vectors.

## Files

- `src/ledger/params.ts`
- `src/ledger/params.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/ledgerParams.test.ts`

## Research

- `Hydra.Ledger.Cardano newLedgerEnv = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Ledger/Cardano.hs`
- `protocol-parameters-dijkstra = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/genesis/protocol-parameters-dijkstra.json`

## Loaded skills

- `cardano-l2-kernel-development: param mapping pitfalls`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
