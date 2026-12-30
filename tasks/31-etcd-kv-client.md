# 31-etcd-kv-client — etcd v3 KV client (range/put/watch/lease) — gateway spike

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #30`

## Task

Implement the etcd v3 client used by protocol v2 over the etcd HTTP gateway (POST /v3/kv/range, /v3/kv/put, /v3/watch streaming NDJSON, /v3/lease/*) with Bun fetch/streams; spike and document gateway-vs-gRPC in docs/decisions/etcd-client.md; implement range prefix end (msg→msh, alive→alivf), CAS put on mod_revision, watch from revision with compaction fallback and revision read; tests against local etcd (from 30) including reconnect.

## Asked vs inferred

- **Asked explicitly:** protocol messages live in etcd key-values with strict watch/CAS semantics.
- **Inferred:** etcd gateway is simpler than gRPC in Bun; fall back to @grpc/grpc-js in the same module if a gateway gap is proven (revision/channel semantics).
- **Out of scope:** no broadcast batching (32), no auth (33).

## Acceptance

1. `bun test tests/etcdKv.test.ts` exits 0: range/put/CAS/watch/lease-keepalive roundtrips against local etcd; compaction fallback reads a fresh revision.
2. docs/decisions/etcd-client.md records measured roundtrip latency + chosen transport, with fallback evidence if any.
3. watch survives a restart of the etcd child or reconnects per policy (tested).

## Files

- `src/network/etcdKv.ts`
- `tests/etcdKv.test.ts`
- `docs/decisions/etcd-client.md`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/etcdKv.test.ts --timeout 60000`

## Research

- `Network/Etcd.hs (watch/CAS sections) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/Etcd.hs`
- `etcd gateway docs = https://etcd.io/docs/v3.6/dev-guide/api_grpc_gateway/`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
