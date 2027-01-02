# 41-blockfrost-backend — Blockfrost chain backend (any Blockfrost API / ryo)

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #28`

## Task

Port the Blockfrost chain backend: REST client for tx submit (with retry policy), address UTxOs, tx status/confirm, block/slot time, pparams/genesis, --blockfrost/--blockfrost-url (project id = file content, network from service). Tests with a local mock server fixture (recorded responses) + optional live preprod run (key env) smoke.

## Asked vs inferred

- **Asked explicitly:** a node-agnostic L1 backend that works however the chain is hosted (ryo/hosted).
- **Inferred:** hydra-node Blockfrost 840 lines port; no N2C required for this backend; errors/retries must keep Hydra submission semantics.
- **Out of scope:** no Direct coupling; no node loop wiring change (29 interface).

## Acceptance

1. `bun test tests/chain.blockfrost.test.ts` exits 0 over recorded HTTP fixtures: tx submit retries, status confirm, UTxO pages, pparams parse.
2. --blockfrost-url required handling + errors equal fixture; network comes from the service not the file.
3. optional live smoke script documented (skips with named reason without key).

## Files

- `src/chain/blockfrost.ts`
- `tests/chain.blockfrost.test.ts`
- `scripts/blockfrost-smoke.sh`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/chain.blockfrost.test.ts --timeout 60000`

## Research

- Chain/Blockfrost.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Blockfrost.hs
- Chain/Blockfrost/Client.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Blockfrost/Client.hs

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

> review-reject 2027-01-02T15:58:47.020Z — Correctness: `convertCostModelsRaw` requires exact model lengths 166/175/350, but protocol-11 parameters carry 332-entry PlutusV1/V2 models (and pv10 carries 297-entry V3); the repo's own protocol-11 fixture is 332/332/350, and `mapProtocolParametersJson` accepts >=166/175/251. I verified that parsing a 332-entry V1 response fails with `BlockfrostClientError DeserialiseError: cost model PlutusV1 must have exactly 166 parameters, got 332`. This breaks pparams parsing on live/current networks.; not retried until a human resets the status
