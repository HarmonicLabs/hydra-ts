# 13-ledger-goldens — Ledger conformance suite (applyTx vs Haskell)

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #12`

## Task

Complete the ledger golden corpus (allowed to add vectors here): applyTx cases covering open-head txs, decommit/decrement, deposits, script txs (valid/invalid), min-UTxO boundary, ref scripts; write tests/ledger.golden.test.ts comparing TS applyTx to every case; port the relevant hydra-tx/golden samples. Record any accepted divergence in docs/ledger-parity.md with evidence.

## Asked vs inferred

- **Asked explicitly:** lock the L2 ledger parity with a golden suite.
- **Inferred:** hydra's ledger is cardano-ledger's Conway rules; parity must be exact for the tested classes.
- **Out of scope:** don't change contracts; no network/node work.

## Acceptance

1. `bun test tests/ledger.golden.test.ts` exits 0 for all ledger vectors.
2. `bun run vectors:check` still exits 0 and SHA256SUMS covers any added vectors.
3. docs/ledger-parity.md lists each test class + Haskell source that generated the expected result.

## Files

- `conformance/vectors/ledger*.json`
- `tests/ledger.golden.test.ts`
- `docs/ledger-parity.md`

Must not touch: contracts/**, src/config/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/ledger.golden.test.ts --timeout 60000`

## Decisions for the human

Open: if a golden output disagrees with both cardano-ledger and gerolamo rules, do not adjust the vector — mark needs-decision with the Haskell reference result.
