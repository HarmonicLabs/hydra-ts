# 11-applytx-phase1 — L2 applyTx phase-1 (Conway UTxO rules)

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #10`

## Task

Assemble the Hydra L2 applyTx phase-1 rules over cardano-ledger-ts and gerolamo's evaluateTxRules where semantics fit: resolve inputs, value preservation, min-ADA/min-UTxO, witnesses, collateral presence, validity bounds, output size limits, reference scripts, no fees. API applyTx(slot, utxo, tx, env) -> {utxo', error?}. Compare UTxO results and error classes against golden ledger vectors.

## Asked vs inferred

- **Asked explicitly:** every L2 tx must be validated like cardano-ledger — consensus among parties rests on this.
- **Inferred:** gerolamo rules are mempool-phase and need a Hydra-fees env adapter; diff against golden outputs to find divergence.
- **Out of scope:** phase-2 script evaluation (12); no chain submission.

## Acceptance

1. `bun test tests/applytx.phase1.test.ts` exits 0 with UTxO deltas and error classes equal to golden vectors.
2. test rejects: unknown input, unbalanced value, missing witness, expired validity bound — each naming the rule.
3. test shows no fees charged under Hydra params (fee field unused) per golden.

## Files

- `src/ledger/applyTx.ts`
- `src/ledger/rules/**`
- `tests/applytx.phase1.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/applytx.phase1.test.ts`

## Research

- `Hydra.Ledger.Cardano applyTx = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Ledger/Cardano.hs`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
