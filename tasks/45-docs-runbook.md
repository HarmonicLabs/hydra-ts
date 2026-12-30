# 45-docs-runbook — Runbook + compatibility docs + final gate

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #44`

## Task

Finish the deliverables: README + docs/RUNBOOK.md (how to run hydra-ts standalone; Direct sockets for cardano-node/Dingo/Gerolamo; Blockfrost/ryo; flags; keys; network etcd), docs/COMPATIBILITY.md (interop matrix status + evidence digests), docs/CONFORMANCE.md (vectors + e2e reports index). Bring package.json scripts into final names used by GOAL checks; confirm `bun run vectors:check`, `bun run e2e:haskell`, `bun run e2e:l1-matrix`, `bun run e2e:tui` all exist and are documented.

## Asked vs inferred

- **Asked explicitly:** make the node operable by a human without the agent's context; close the goal honestly.
- **Inferred:** all evidence recorded under docs/reports/ with gate digests.
- **Out of scope:** no new functionality.

## Acceptance

1. README + RUNBOOK + COMPATIBILITY + CONFORMANCE exist and name the exact commands; every GOAL check listed here exists as a script and is documented.
2. `harbor gate hydra-ts` exits 0 with digest; docs/reports lists final evidence.
3. `bun x tsc --noEmit` and `bun test` exit 0.

## Files

- `README.md`
- `docs/**`
- `package.json`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
