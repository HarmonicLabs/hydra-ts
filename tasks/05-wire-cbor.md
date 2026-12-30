# 05-wire-cbor — Hydra network/snapshot CBOR wire model (byte-equal)

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #03`

## Task

Define the protocol data model and CBOR codecs: Message (ReqTx, ReqSn{snapshotVersion,snapshotNumber,transactionIds,decommitTx,depositTxId}, AckSn{signed,snapshotNumber}, ReqDec), Signed envelope {payload, signature, party}, Snapshot (headId, version, number, accumulator, appliedAccumulator, utxo?), HeadId, Party, HeadParameters, SnapshotNumber/SnapshotVersion. Encoding must be byte-equal to Haskell generic CBOR (cborg-generic-tagged) — validate against conformance/vectors/wire*.json; decode must reject wrong shapes; roundtrip encode→decode→encode stable.

## Asked vs inferred

- **Asked explicitly:** the exact wire bytes interop depends on.
- **Inferred:** Haskell's genericToCBOR uses cborg-generic-tagged (record/tag conventions); no hand-rolled assumptions — follow vectors.
- **Out of scope:** no signing (06), no API JSON (34).

## Acceptance

1. `bun test tests/wire.test.ts` exits 0 with byte-equal encode for every message/snapshot vector.
2. wrong-field-count / tagged-string / integer-overflow decodes throw typed errors.
3. encode(decode(bytes)) === bytes for every vector (roundtrip).

## Files

- `src/wire/messages.ts`
- `src/wire/snapshot.ts`
- `src/wire/encoding.ts`
- `src/wire/headTypes.ts`
- `tests/wire.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/wire.test.ts`

## Research

- `Network/Message.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/Message.hs`
- `Network/Authenticate.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/Authenticate.hs`
- `Tx/Snapshot.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/Snapshot.hs`

## Loaded skills

- `cardano-l2-kernel-development: CBOR roundtrip/constructor pitfalls`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
