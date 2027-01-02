# 34-api-http-routes — API HTTP routes + encodings per api.yaml

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #29`

## Task

Implement the HTTP API on Bun.serve: GET /config /head /snapshot /snapshot/utxo /snapshot/last-seen /commits /protocol-parameters; POST /snapshot /commit /decommit /cardano-transaction /transaction; DELETE /commits/{id}; status codes 200/202/400/404/500/503 per hydra-node; JSON + CBOR content negotiation where upstream supports; request bodies validated (strict). Tests validate every response against contracts/api.yaml with golden JSON samples.

## Asked vs inferred

- **Asked explicitly:** the client API contract must be byte/JSON compatible with api.yaml for hydra-tui and SDKs.
- **Inferred:** routes from HTTPServer.hs; serve API on api-host:api-port; encoding negotiation header as upstream.
- **Out of scope:** no WS stream (35), no projections logic (36).

## Acceptance

1. `bun test tests/api.http.test.ts` exits 0: each route returns schema-valid JSON for golden fixtures; bad bodies give 400 with reason; unknown path 400.
2. CBOR content negotiation returns canonical CBOR for a golden sample.
3. /commit draft response equals the golden draft tx for fixture.

## Files

- `src/api/http.ts`
- `src/api/encoding.ts`
- `tests/api.http.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/api.http.test.ts --timeout 60000`

## Research

- HTTPServer.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/HTTPServer.hs
- api.yaml = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/json-schemas/api.yaml
- WireFormat.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/WireFormat.hs

## Loaded skills

- `cardano-cips: hydra API context (if needed)`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

> review-reject 2027-01-02T07:54:51.744Z — Scope: clean enough — adds only src/api/encoding.ts, src/api/http.ts, tests/api.http.test.ts (plus slice research prefetch + MEMORY log, matching prior slices); contracts/** and conformance/vectors/** untouched.; not retried until a human resets the status
