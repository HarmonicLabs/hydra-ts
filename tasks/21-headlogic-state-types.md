# 21-headlogic-state-types — HeadLogic state model + event codecs

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #06`

## Task

Port the HeadLogic data model: Input, Outcome/Effect, HeadState variants (Open, Closed, ReadyToFanout, FanoutProgress, Settled), CoordinatedHeadState + Snapshots/Commits/Replay/Topology, Deposits, FanoutProgress, NodeState, aggregateNodeState, StateEvent + limits; JSON/CBOR codecs of states must match golden state-vector files.

## Asked vs inferred

- **Asked explicitly:** the reducer's state must serialise/roundtrip identically to Haskell's persisted StateEvent for replay parity.
- **Inferred:** pure data (no IO); serialization follows the wire vectors; StateEvent shape drives the event store (27).
- **Out of scope:** no transition rules (22+).

## Acceptance

1. `bun test tests/headlogic.state.test.ts` exits 0: state roundtrip encode/decode equals golden for fixtures.
2. aggregateNodeState and pending-state helpers pass ported unit fixtures.
3. wrong field counts/shapes throw typed errors.

## Files

- `src/headLogic/types.ts`
- `src/headLogic/state.ts`
- `src/headLogic/stateEvent.ts`
- `tests/headlogic.state.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/headlogic.state.test.ts`

## Research

- `State.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/State.hs`
- `State/Head.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/State/Head.hs`
- `State/Coordinated.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/State/Coordinated.hs`
- `StateEvent.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/StateEvent.hs`
- `Input.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Input.hs`
- `Outcome.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/HeadLogic/Outcome.hs`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

