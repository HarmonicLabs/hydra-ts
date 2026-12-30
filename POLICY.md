# POLICY — hydra-ts blast radius

The harbor loop may touch only what a card's `## Files` names. Everything here is a hard line.

## Loop may edit

- `src/**`, `tests/**`, `scripts/**`, `docs/**`
- `package.json` only where a card names it (new dependency pins); `tsconfig.json` only where named
- `conformance/vectors/**` only in slices 03 and 13 (the only slices allowed to add vectors);
  afterwards vectors are frozen and golden-checked
- new files under `tasks/**`? no — the queue is the human's; do not add/rename cards

## Human-only (protected by the recipe)

- `contracts/**` — vendored upstream artifacts (scripts, CRS, api.yaml, networks.json)
- `conformance/vectors/**` — golden vectors
- `workflow/recipes/hydra-ts.json` (harbor root) — the gate definition
- `SPEC.md`, `PLAN.md`, `GOAL.md`, `POLICY.md`, `.harbor/**`

## Rules

- Never edit a golden vector, recipe, or policy to make the gate pass. If a vector disagrees with
  the implementation, the code is wrong until proven otherwise with a new Haskell-generated vector.
- Never recompile or alter the Plutus scripts; script hashes are the on-chain contract.
- No pushes, no merges to trunk (`harbor merge` is the operator's path; humans merge).
- No mainnet transactions with real funds without explicit confirmation.
- One slice = one branch = one PR; keep the diff under ~400 lines / ~5 files or split the card.
