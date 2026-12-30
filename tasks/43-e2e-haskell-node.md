# 43-e2e-haskell-node — E2E interop: TS node + Haskell hydra-node 2.5.0 Head

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #42`

## Task

Build `bun run e2e:haskell` (scripts/e2e/haskell-interop.sh): 2-party Head where party A is the TS node and party B is the Haskell hydra-node 2.5.0 docker image (ghcr.io/cardano-scaling/hydra-node), over the etcd protocol v2 (each party its etcd member) and L1 backend configured. Run the full lifecycle and assert shared snapshots (signatures/SnapshotConfirmed) and settlement. Emit a report.

## Asked vs inferred

- **Asked explicitly:** the real proof that the wire model, network and API are Haskell-interoperable.
- **Inferred:** docker image tag matching 2.5.0; TS node's etcd must join the same cluster (same listen/advertise/peers config).
- **Out of scope:** no hydra-tui (44).

## Acceptance

1. `bun run e2e:haskell` exits 0: snapshot signatures verify across parties; final HeadIsFinalized on both nodes.
2. report JSON records party ids, snapshot numbers, tx ids, backend used; docs/reports entry added.
3. message CBOR/Signed exchanged is decoded by the Haskell peer without auth rejection logs.

## Files

- `scripts/e2e/**`
- `docs/reports/**`
- `package.json`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `e2e: bun run e2e:haskell`

## Decisions for the human

Open: docker image tag for 2.5.0 (ghcr.io/cardano-scaling/hydra-node:2.5.0?) if missing use the pinned source build — decide with evidence at slice start.
