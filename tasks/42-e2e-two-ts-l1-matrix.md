# 42-e2e-two-ts-l1-matrix — E2E: two TS nodes full lifecycle over the L1 matrix

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #41`

## Task

Build the e2e harness (`bun run e2e:l1-matrix`, scripts/e2e/): start two TS nodes (party A/B) and drive open → commit → L2 txs → snapshot → deposit → increment → decommit → decrement → close → contest → fanout → settled against each configured L1 backend (Direct sockets for Gerolamo / Dingo / cardano-node via E2E_L1 env list; Blockfrost via ryo/hosted). Restart+replay a node mid-flow and assert it resumes.

## Asked vs inferred

- **Asked explicitly:** the node alone (TS↔TS) must run the whole Head lifecycle on every L1 implementation.
- **Inferred:** devnet/preprod credentials via env; harness emits a report JSON with events/heads and exits non-zero on any failure.
- **Out of scope:** no Haskell hydra-node (43).

## Acceptance

1. `bun run e2e:l1-matrix` exits 0 for the configured L1 list (report contains one lifecycle per backend with HeadIsFinalized).
2. restart mid-flow: replayed node reaches same head state; restart of etcd/data dir fine.
3. report saved under docs/reports/ and references node ids + headIds.

## Files

- `scripts/e2e/**`
- `tests/e2e/**`
- `package.json`
- `docs/reports/**`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `e2e: bun run e2e:l1-matrix`

## Decisions for the human

Open: exact devnet provisioning per L1 (Gerolamo devnet, Dingo devnet, cardano-node preprod) — env contract E2E_L1; if none configured the check fails with a named missing env (goal close needs it configured).
