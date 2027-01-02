# 36-api-projections — API projections + commit/decommit handlers

> One slice = one branch = one PR.

**Status:** done
**Size:** S
**Depends on:** `After #35`

## Task

Port projection logic: /head state description, /snapshot helpers, /commits (pending deposits/recoverable commits), draft commit (Simple/Full request) flow and decommit request handling with replies tied to node state; golden JSON matches.

## Asked vs inferred

- **Asked explicitly:** queries from clients must mirror hydra-node's projections (head/snapshot/commit views).
- **Inferred:** projections read NodeState; handlers raise client inputs and await replies per API semantics.
- **Out of scope:** no new routes (only fill handlers).

## Acceptance

1. `bun test tests/api.projections.test.ts` exits 0: golden JSON for head/snapshot snippets equal; commit draft request gives expected tx; decommit request shows pending then confirmed response.
2. error mapping (404 when nothing, 400 on invalid input) asserted.

## Files

- `src/api/projections.ts`
- `src/api/commitDraft.ts`
- `tests/api.projections.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/api.projections.test.ts --timeout 60000`

## Research

- Projection.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/Projection.hs
- HTTPServer.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/HTTPServer.hs

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

> review-reject 2027-01-02T10:31:02.392Z — Correctness (edge): `headIdProjection` in src/api/projections.ts:128-131 returns `state.state.headId` for `Finalized`. Upstream `getHeadId` (research/wsserver-hs.txt:250-256, same pin) returns `Nothing` for `Finalized` ("node is available for a new Head; its completed Head stays terminal"), and slice-35 src/api/ws.ts:202-207 already returns `null` for `Finalized`. The new "projection" therefore reports a stale `hydraHeadId` on a finalized head and contradicts upstream semantics.; not retried until a human resets the status
