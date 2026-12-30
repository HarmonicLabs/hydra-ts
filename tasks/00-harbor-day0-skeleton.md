# 00-harbor-day0-skeleton — Greenfield skeleton + gate hydra-ts

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `none`

## Task

Turn this greenfield repo into a gated one: pin Bun + TypeScript strict, write the walking skeleton (package.json scripts, tsconfig with types:['bun'], src/index.ts CLI stub printing version, tests/smoke.test.ts, .gitignore), register the harbor recipe hydra-ts with `harbor init --repo /media/bakon/data/Dev/HarmonicLabs/hydra-ts --name hydra-ts` then finalize it (steps: typecheck + unit tests; bootstrap bun install --frozen-lockfile; protect contracts/ and conformance/vectors/), and confirm `harbor gate hydra-ts` passes. Seed a skipped todo test for the first real behaviour (Hydra key signing).

## Asked vs inferred

- **Asked explicitly:** create the gate so the harbor loop can run (Day 0 of SPEC.md/PLAN.md).
- **Inferred:** the gate is typecheck + unit tests and the repo must be a git repo with a main branch for worktrees.
- **Out of scope:** no product code beyond the CLI stub; no contracts vendored (slice 01); no transport or chain work.

## Acceptance

1. `harbor gate hydra-ts --repo /media/bakon/data/Dev/HarmonicLabs/hydra-ts` exits 0 and prints a PASS digest.
2. `bun x tsc --noEmit -p tsconfig.json` exits 0 and `bun test` exits 0 (smoke test only; the todo test is skipped).
3. `harbor slices --repo /media/bakon/data/Dev/HarmonicLabs/hydra-ts` lists 46 cards and `harbor status` shows the repo armed.
4. Recipe workflow/recipes/hydra-ts.json exists in the harbor root with repo/base main, steps typecheck+unit, bootstrap bun install --frozen-lockfile, protect ["contracts/","conformance/vectors/"].

## Files

- `package.json`
- `tsconfig.json`
- `src/index.ts`
- `tests/smoke.test.ts`
- `tests/todo.test.ts`
- `.gitignore`
- `.harbor/mode`

Must not touch: contracts/**, conformance/vectors/**, SPEC.md, PLAN.md, GOAL.md, POLICY.md.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/smoke.test.ts`

## Research

- `hydra-node.cabal = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/hydra-node.cabal`

## Loaded skills

- `harbor: the gate recipe contract and Day 0 checklist`
- `cardano-l2-kernel-development: tsconfig types bun / verbatimModuleSyntax pitfalls`

## Decisions for the human

Recipe is created by harbor init (freezing the gate) as part of the slice — adding protect paths to that fresh recipe is allowed; editing it later to make a failing gate green is not.

**Evidence:** gate `4131efffa237858d` · commit `# 00-harbor-day0-skeleton — Greenfield skeleton + gate hydra-ts

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `none`

## Task

Turn this greenfield repo into a gated one: pin Bun + TypeScript strict, write the walking skeleton (package.json scripts, tsconfig with types:['bun'], src/index.ts CLI stub printing version, tests/smoke.test.ts, .gitignore), register the harbor recipe hydra-ts with `harbor init --repo /media/bakon/data/Dev/HarmonicLabs/hydra-ts --name hydra-ts` then finalize it (steps: typecheck + unit tests; bootstrap bun install --frozen-lockfile; protect contracts/ and conformance/vectors/), and confirm `harbor gate hydra-ts` passes. Seed a skipped todo test for the first real behaviour (Hydra key signing).

## Asked vs inferred

- **Asked explicitly:** create the gate so the harbor loop can run (Day 0 of SPEC.md/PLAN.md).
- **Inferred:** the gate is typecheck + unit tests and the repo must be a git repo with a main branch for worktrees.
- **Out of scope:** no product code beyond the CLI stub; no contracts vendored (slice 01); no transport or chain work.

## Acceptance

1. `harbor gate hydra-ts --repo /media/bakon/data/Dev/HarmonicLabs/hydra-ts` exits 0 and prints a PASS digest.
2. `bun x tsc --noEmit -p tsconfig.json` exits 0 and `bun test` exits 0 (smoke test only; the todo test is skipped).
3. `harbor slices --repo /media/bakon/data/Dev/HarmonicLabs/hydra-ts` lists 46 cards and `harbor status` shows the repo armed.
4. Recipe workflow/recipes/hydra-ts.json exists in the harbor root with repo/base main, steps typecheck+unit, bootstrap bun install --frozen-lockfile, protect ["contracts/","conformance/vectors/"].

## Files

- `package.json`
- `tsconfig.json`
- `src/index.ts`
- `tests/smoke.test.ts`
- `tests/todo.test.ts`
- `.gitignore`
- `.harbor/mode`

Must not touch: contracts/**, conformance/vectors/**, SPEC.md, PLAN.md, GOAL.md, POLICY.md.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/smoke.test.ts`

## Research

- `hydra-node.cabal = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/hydra-node.cabal`

## Loaded skills

- `harbor: the gate recipe contract and Day 0 checklist`
- `cardano-l2-kernel-development: tsconfig types bun / verbatimModuleSyntax pitfalls`

## Decisions for the human

Recipe is created by harbor init (freezing the gate) as part of the slice — adding protect paths to that fresh recipe is allowed; editing it later to make a failing gate green is not.
`
