# 30-etcd-subprocess — etcd subprocess: embedded binary + flags mapping

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #28`

## Task

Start the Hydra network's etcd member as a subprocess: bundle etcd 3.6.6 linux binary (fetch script + asset, Apache-2.0 notice) or use --use-system-etcd; map NetworkConfiguration flags exactly like hydra-node (--name advertise, --data-dir persistenceDir/etcd/<sha256(clusterPeers)>, --listen-peer-urls, --initial-advertise-peer-urls, --listen-client-urls at 127.0.0.1:<2379 + listenPort - 5001>, --listen-client-http-urls 127.0.0.1:0, --advertise-client-urls, --initial-cluster-token hydra-network-1, --initial-cluster). Manage start/stop/health; tests start a one-node and two-node cluster locally.

## Asked vs inferred

- **Asked explicitly:** the network layer is etcd now (protocol v2) — the node must spawn it exactly like hydra-node.
- **Inferred:** etcd handles cluster membership/watch/leases; our process only needs client access; system etcd is opt-in.
- **Out of scope:** no KV client (31).

## Acceptance

1. `bun test tests/etcd.process.test.ts` exits 0: spawned etcd answers a health request; flags match the spec table; client port formula 2379+listenPort-5001 asserted.
2. two-node initial-cluster (peers) starts with both members alive; stop kills cleanly; --use-system-etcd path tested with PATH stub.
3. scripts/fetch-etcd.sh --check confirms pinned binary hash; NOTICE/license recorded.

## Files

- `src/network/etcdProcess.ts`
- `tests/etcd.process.test.ts`
- `scripts/fetch-etcd.sh`
- `assets/etcd/**`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/etcd.process.test.ts`

## Research

- `Network/Etcd.hs (spawn flags) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/Etcd.hs`
- `Network/EtcdBinary.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/EtcdBinary.hs`

## Loaded skills

- `gerolamo-node-orientation: fleet conventions (if testing against real etcd hosts)`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
