# hydra-ts — standalone Hydra node in TypeScript

Port of Haskell `hydra-node` **2.5.0** (`cardano-scaling/hydra` @ `3432926`, 2026-12-30) to
Bun/TypeScript: runs a full coordinated Hydra Head, interoperates with Haskell `hydra-node`
peers over network protocol v2 (etcd), and talks L1 through Direct N2C (cardano-node, Dingo,
Gerolamo) or any Blockfrost-compatible API.

- **Contract:** [SPEC.md](SPEC.md) — frozen stack, wire contracts, interop matrix, non-goals.
- **Plan:** [PLAN.md](PLAN.md) — phases, slices, Haskell→TS map, oracle, risks, estimates.
- **Goal:** [GOAL.md](GOAL.md) — harbor standing goal (checks decide done).
- **Queue:** `tasks/NN-*.md` — 46 harbor slices; `harbor gate hydra-ts` is the gate.
- **Blast radius:** [POLICY.md](POLICY.md).

Nothing here is built yet: slice `00-harbor-day0-skeleton` is the first loop slice.
