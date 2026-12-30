# 12-applytx-phase2 — L2 applyTx phase-2: Plutus script evaluation

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #11`

## Task

Add phase-2 evaluation to the L2 applyTx: run Plutus V1/V2/V3 scripts via @harmoniclabs/plutus-machine with ledger cost models and execution budgets; handle redeemers, datums (inline + witness), reference inputs/scripts, collateral and is_valid handling. Match golden exUnits and errors from the ledger vectors.

## Asked vs inferred

- **Asked explicitly:** L2 txs may spend scripts; parties must budget/evaluate them exactly.
- **Inferred:** cost models come from the same protocol parameters (PLUTUS cost models); reuse plutus-machine; compare exUnits to Haskell golden.
- **Out of scope:** no L1 script build (15+).

## Acceptance

1. `bun test tests/applytx.phase2.test.ts` exits 0: evaluated exUnits equal golden vectors.
2. script failure marks tx invalid with collateral rules from golden; budget overflow rejects with the step/mem limit named.
3. inline datum vs witness datum resolution asserted per golden case.

## Files

- `src/ledger/scripts.ts`
- `src/ledger/applyTx.ts`
- `tests/applytx.phase2.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/applytx.phase2.test.ts --timeout 60000`

## Research

- `Hydra.Ledger.Cardano applyTx (scripts note) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Ledger/Cardano.hs`
- `hydra-tx Evaluate.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Ledger/Cardano/Evaluate.hs`

## Loaded skills

- `cardano-l2-kernel-development: plutus-machine/CEK patterns`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
