# 32-network-broadcast — Network protocol v2: batching, msg keys, alive leases, connectivity

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #31`

## Task

Port the Hydra network broadcast protocol v2: encode a batch of CBOR messages into one etcd value at msg-<your host>; watch peers' msg-* keys; batch boundary/clear semantics; alive-<host> leases + version compare-and-swap (version key) determining membership and connectivity events; version-mismatch behaviour. Tests: two real TS network instances exchange signed messages via local etcd; connectivity sequence matches expected (no reconnect storm).

## Asked vs inferred

- **Asked explicitly:** network protocol v2 over etcd is the peer transport, and Haskell nodes speak it.
- **Inferred:** key names and watch ranges per hydra-node Etcd.hs; values are CBOR list of messages; batching saves Raft commits.
- **Out of scope:** no Ed25519 auth wrapper (33); no node loop hookup.

## Acceptance

1. `bun test tests/network.broadcast.test.ts` exits 0: two instances deliver batch messages both directions; msg-* value decodes to CBOR list of messages; connectivity events emitted once per change.
2. CAS version mismatch produces the expected connectivity/version event; compaction/replay case covered.
3. test asserts one Raft write per batch (put count).

## Files

- `src/network/broadcast.ts`
- `src/network/alive.ts`
- `tests/network.broadcast.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/network.broadcast.test.ts --timeout 60000`

## Research

- `Network/Etcd.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/Etcd.hs`
- `CHANGELOG protocol v2 = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/CHANGELOG.md`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
