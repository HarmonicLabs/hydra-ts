# 01-contracts-vendor — Vendor pinned hydra 2.5.0 contracts

> One slice = one branch = one PR.

**Status:** done
**Size:** S
**Depends on:** `After #00`

## Task

Vendor the frozen upstream artifacts into contracts/: compiled Plutus V3 scripts (vHead.plutus, mHead.plutus, vCRS.plutus), plutus.json, trusted_setup.json, api.yaml, common.yaml, the 2.5.0 entries of networks.json, hydra-tx golden sample, protocol-parameters-dijkstra.json. Record upstream repo/commit/tag in contracts/VERSION, write contracts/SHA256SUMS, and add scripts/fetch-contracts.sh that re-fetches from commit 343292628ec5f2b0c4306e108378cc46b906b525. Add tests/contracts.test.ts that parses every artifact (plutus script CBOR, CRS counts 32768/65, api.yaml parse, golden JSON, networks 2.5.0 ids present) and verifies SHA256SUMS.

## Asked vs inferred

- **Asked explicitly:** freeze the wire contracts from hydra 2.5.0 (SPEC.md Wire contracts).
- **Inferred:** artifacts are reused as-is (compiled scripts already public); no recompilation.
- **Out of scope:** no parsing/encoding code beyond the vendoring test.

## Acceptance

1. `bun test tests/contracts.test.ts` exits 0 and asserts CRS g1_monomial=32768, g2_monomial=65, api.yaml has the ServerOutput/ClientInput definitions, networks.json 2.5.0 ids match SPEC.md.
2. `sha256sum -c contracts/SHA256SUMS` exits 0.
3. `bash scripts/fetch-contracts.sh --check` reports all files present at the pinned commit (re-fetch produces identical hashes).

## Files

- `contracts/**`
- `tests/contracts.test.ts`
- `scripts/fetch-contracts.sh`
- `docs/contracts.md`

Must not touch: conformance/vectors/**, SPEC.md, PLAN.md.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/contracts.test.ts`

## Research

- `hydra-plutus/plutus.json = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/plutus.json`
- `hydra-node/json-schemas/api.yaml = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/json-schemas/api.yaml`
- `hydra-node/networks.json = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/networks.json`
- `hydra-tx/genesis = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/genesis/protocol-parameters-dijkstra.json`

## Loaded skills

- `cardano-l2-kernel-development: golden-file discipline`
- `harmoniclabs-libs-hub: where canonical artifacts/builds live`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

**Evidence:** gate `f3986b2f1e203262` · commit `# 01-contracts-vendor — Vendor pinned hydra 2.5.0 contracts

> One slice = one branch = one PR.

**Status:** done
**Size:** S
**Depends on:** `After #00`

## Task

Vendor the frozen upstream artifacts into contracts/: compiled Plutus V3 scripts (vHead.plutus, mHead.plutus, vCRS.plutus), plutus.json, trusted_setup.json, api.yaml, common.yaml, the 2.5.0 entries of networks.json, hydra-tx golden sample, protocol-parameters-dijkstra.json. Record upstream repo/commit/tag in contracts/VERSION, write contracts/SHA256SUMS, and add scripts/fetch-contracts.sh that re-fetches from commit 343292628ec5f2b0c4306e108378cc46b906b525. Add tests/contracts.test.ts that parses every artifact (plutus script CBOR, CRS counts 32768/65, api.yaml parse, golden JSON, networks 2.5.0 ids present) and verifies SHA256SUMS.

## Asked vs inferred

- **Asked explicitly:** freeze the wire contracts from hydra 2.5.0 (SPEC.md Wire contracts).
- **Inferred:** artifacts are reused as-is (compiled scripts already public); no recompilation.
- **Out of scope:** no parsing/encoding code beyond the vendoring test.

## Acceptance

1. `bun test tests/contracts.test.ts` exits 0 and asserts CRS g1_monomial=32768, g2_monomial=65, api.yaml has the ServerOutput/ClientInput definitions, networks.json 2.5.0 ids match SPEC.md.
2. `sha256sum -c contracts/SHA256SUMS` exits 0.
3. `bash scripts/fetch-contracts.sh --check` reports all files present at the pinned commit (re-fetch produces identical hashes).

## Files

- `contracts/**`
- `tests/contracts.test.ts`
- `scripts/fetch-contracts.sh`
- `docs/contracts.md`

Must not touch: conformance/vectors/**, SPEC.md, PLAN.md.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/contracts.test.ts`

## Research

- `hydra-plutus/plutus.json = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/plutus.json`
- `hydra-node/json-schemas/api.yaml = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/json-schemas/api.yaml`
- `hydra-node/networks.json = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/networks.json`
- `hydra-tx/genesis = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/genesis/protocol-parameters-dijkstra.json`

## Loaded skills

- `cardano-l2-kernel-development: golden-file discipline`
- `harmoniclabs-libs-hub: where canonical artifacts/builds live`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
`
