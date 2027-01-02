# 22-headlogic-open-snapshot — HeadLogic: open / commit / snapshot rules

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #21`

## Task

Port the opening + snapshot rules: ClientInput Init/Commit, Network ReqTx / ReqSn / AckSn / ReqDec handling, snapshot leader/topology, snapshot candidate creation, signature verification, confirming snapshots (including pending action applied semantics). Wire the Interpreter entry point that maps Input -> Outcome/Effects.

## Asked vs inferred

- **Asked explicitly:** these rules are how parties agree on state (the core of the Head protocol).
- **Inferred:** pure functions; use wire codecs from 05/06; tests built from Haskell rule tests + vectors.
- **Out of scope:** no on-chain close/contest rules (24); no ledger call yet beyond 11-12 hooks.

## Acceptance

1. `bun test tests/headlogic.openSnapshot.test.ts` exits 0: each ported Haskell rule case yields the same Outcome/Effects (compare JSON golden).
2. invalid snapshot signature or wrong snapshot number is rejected per rules with named error.
3. the interpreter stays pure (no IO import).

## Files

- `src/headLogic/openSnapshot.ts`
- `src/headLogic/interpreter.ts`
- `tests/headlogic.openSnapshot.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/headlogic.openSnapshot.test.ts`

## Research

- `Rules/Coordinated.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Coordinated.hs`
- `Rules/Network/ReqSn.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Network/ReqSn.hs`
- `Rules/Network/AckSn.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Network/AckSn.hs`
- `Rules/Network/ReqTx.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Rules/Network/ReqTx.hs`
- `Snapshot/Verification.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Snapshot/Verification.hs`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

