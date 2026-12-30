# 28-cli-config — CLI flags parity + YAML config + validation

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #27`

## Task

Port the hydra-node CLI/config surface: the 39 flags in SPEC.md (hydra-ts --help, --version), config YAML via --config (base-url under chain.backend, key paths, etc.), defaults, validation errors for bad values; docs/flags.md with the full mapping to hydra-node; load key files + protocol params the same way. CLI must accept the same invocations a Haskell hydra-node command line uses.

## Asked vs inferred

- **Asked explicitly:** drop-in replacement means scripts/tutorials pointing at hydra-node flags must work with hydra-ts.
- **Inferred:** flag names+semantics identical; --config is YAML mirroring hydra-node config; help text need not be identical beyond flags.
- **Out of scope:** no node loop start (29) beyond a --version/--help smoke.

## Acceptance

1. `bun test tests/cli.test.ts` exits 0: parser accepts every flag in SPEC.md with correct type, rejects invalid values with named errors.
2. `bun x bun src/index.ts --help` (or bun run) exits 0 and lists all 39 flags; --version prints hydra-ts + protocol 2.5.0.
3. docs/flags.md has a row per flag with hydra-node equivalent.

## Files

- `src/cli.ts`
- `src/config/options.ts`
- `src/config/configYaml.ts`
- `tests/cli.test.ts`
- `docs/flags.md`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/cli.test.ts`

## Research

- `Hydra Options.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Options.hs`
- `docs configuration = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/docs/docs/configuration.md`

## Loaded skills

- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
