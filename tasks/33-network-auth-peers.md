# 33-network-auth-peers — Signed envelopes + peer auth (withAuthentication)

> One slice = one branch = one PR.

**Status:** ready
**Size:** S
**Depends on:** `After #32`

## Task

Port the authenticated network component: sign outgoing Message with Hydra Ed25519 key (Signed envelope), verify incoming Signed against the party vkey and the configured party list, drop invalid; wire peers list + NetworkConnected/Disconnected/Version mismatch outputs. Golden signatures + invalid cases.

## Asked vs inferred

- **Asked explicitly:** unauthenticated or foreign-party messages must be rejected — same as Haskell withAuthentication.
- **Inferred:** use slice 04/05; golden signed vectors are the oracle.
- **Out of scope:** no API/node integration (34+. network loop hookup at 29 wiring adaptation).

## Acceptance

1. `bun test tests/network.auth.test.ts` exits 0: signed envelope bytes equal golden; tampered signature/party/foreign key discarded; valid accepted.
2. delivers only Authenticated messages to consumer callback (asserted).

## Files

- `src/network/auth.ts`
- `src/network/peers.ts`
- `tests/network.auth.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/network.auth.test.ts`

## Research

- `Network/Authenticate.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Network/Authenticate.hs`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.
