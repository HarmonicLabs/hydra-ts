# 37-chain-observation — L1 chain observation model: ChainState + history + rollback

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #20`

## Task

Port the chain-state model: ChainState/ChainStateHistory (initialChainState, unsynced period, chain sync), classify observed Hydra protocol txs into ChainInput (HeadOpened, CommitObserved, DepositObserved, DecrementObserved, CloseObserved, ContestObserved, FanoutObserved), apply rollback through history, and expose queries: script registry UTxOs, head state/datum, pending deposits, pparams, genesis, slot-time conversion inputs. Use recorded block goldens (Conway + Dijkstra).

## Asked vs inferred

- **Asked explicitly:** chain backend differences (cardano-node/Dingo/Gerolamo/Blockfrost) must not change what the node observes.
- **Inferred:** pure observation layer over decoded blocks (slice 20) with a ChainStateHistory; rollback support by truncation.
- **Out of scope:** no socket connection (38).

## Acceptance

1. `bun test tests/chain.observation.test.ts` exits 0: golden block fixtures produce expected ChainInput + ChainState; rollback restores previous state; non-hydra blocks are no-ops.
2. Dijkstra block fixture (if eras available) observed identically to golden (or gap escalated).

## Files

- `src/chain/observation.ts`
- `src/chain/chainState.ts`
- `src/chain/chainHistory.ts`
- `tests/chain.observation.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/chain.observation.test.ts --timeout 60000`

## Research

- `Chain/Direct/State.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Direct/State.hs`
- `Chain/ChainState.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Chain/ChainState.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
