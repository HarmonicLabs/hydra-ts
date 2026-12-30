# 23-headlogic-tx-decommit — HeadLogic: L2 txs + decommit rules

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #22`

## Task

Port L2 tx submission (ClientPostTx, ReqTx), decommit request/approval (Client Decommit), decrement effects, and the tx application into the Ledger (11-12) feeding new snapshot candidates.

## Asked vs inferred

- **Asked explicitly:** users transact on L2 and move value back out via decommit.
- **Inferred:** ledger applyTx errors surface as rejected input outcomes; decommit only with party approvals.
- **Out of scope:** no close/contest (24).

## Acceptance

1. `bun test tests/headlogic.txDecommit.test.ts` exits 0: ported cases match golden outcomes; invalid tx rejected with named error; decommit pending/confirmed transitions equal golden.
2. no IO in rules.

## Files

- `src/headLogic/txDecommit.ts`
- `tests/headlogic.txDecommit.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/headlogic.txDecommit.test.ts`

## Research

- `Rules/Transactions.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Transactions.hs`
- `Rules/Decommit.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Decommit.hs`
- `Rules/Client/Decommit.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Client/Decommit.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
