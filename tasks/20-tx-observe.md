# 20-tx-observe — Observe L1 Hydra protocol txs (block decode, eras)

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #19`

## Task

Port hydra-tx Observe: decode L1 blocks/transactions (Conway and Dijkstra era-aware via cardano-ledger-ts) and classify Hydra protocol txs: Init (head opened: headId, parties, params), Commit (vkey, utxo hash), Deposit, Increment, Decrement, Close (snapshot), Contest, Fanout (part/full), Recover; extract datum/redeemer fields needed as ChainInput. Compare classification + fields against golden observation vectors and recorded blocks.

## Asked vs inferred

- **Asked explicitly:** the node drives its HeadLogic from what it observes on L1, including after a hard fork.
- **Inferred:** reuse slice 05 CBOR model + cardano-ledger-ts era decoding; Dijkstra block header/body handling comes from ledger-ts (if a gap → needs-decision).
- **Out of scope:** no chain sync socket (38); no handlers (39).

## Acceptance

1. `bun test tests/tx.observe.test.ts` exits 0: every golden observation vector classifies + fields equal expected.
2. a non-hydra tx decodes to null without false positives.
3. Dijkstra-era block fixture decodes and classifies (or missing-era gap reported to human).

## Files

- `src/tx/observe.ts`
- `src/tx/observe.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/tx.observe.test.ts --timeout 60000`

## Research

- `hydra-tx Observe.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Observe.hs`
- `hydra-tx ChainState = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Chain/ChainState.hs`

## Loaded skills

- `cardano-l2-kernel-development: Dijkstra/era decode note`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

