# 38-n2c-client — N2C client: handshake, LocalChainSync, LocalTxSubmit, LocalStateQuery

> One slice = one branch = one PR.

**Status:** ready
**Size:** M
**Depends on:** `After #37`

## Task

Build Direct backend's N2C client with @harmoniclabs/ouroboros-miniprotocols-ts: handshake (network magic + N2C versions), LocalChainSync (mini-protocol 5) with point/rollback, LocalTxSubmission (ergo responses), LocalStateQuery (pparams, genesis, era history/current era, time handle), LocalTxMonitor where useful; add scripts/n2c-smoke.sh proving the handshake/queries against a socket of each L1 node (cardano-node, Dingo, Gerolamo) when provided.

## Asked vs inferred

- **Asked explicitly:** Direct backend must talk to any standard node-to-client implementation, not just Haskell cardano-node.
- **Inferred:** the harmoniclabs library already exposes LocalChainSync/ LocalTxSubmitClient / LocalStateQueryClient; Dingo (gouroboros) and Gerolamo serve NtC; fixtures should not hardcode cardano-node's dialect.
- **Out of scope:** no handlers/store wiring (39); no wallet (40).

## Acceptance

1. `bun test tests/n2c.test.ts` exits 0 with fixture protocol message vectors (no socket needed).
2. `bash scripts/n2c-smoke.sh` exits 0 when given a node socket (env N2C_SOCKET/NETWORK_MAGIC); reports skip with named reason if env absent?  (see Decisions)
3. handshake rejects wrong network magic; LSQ query decodes pparams/genesis/era-history for fixture.

## Files

- `src/chain/direct/n2c.ts`
- `tests/n2c.test.ts`
- `scripts/n2c-smoke.sh`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/n2c.test.ts`

## Research

- `Chain/Direct.hs (client imports) = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Direct.hs`
- `Direct/TimeHandle.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/Chain/Direct/TimeHandle.hs`

## Loaded skills

- `cardano-protocol-ts-port: N2C protocol notes`
- `gerolamo-node-orientation: where fleet nodes/sockets are`

## Decisions for the human

Open: smoke script env contract and whether protocol allows N2C versions 16 (Dingo/Gerolamo) vs cardano-node's; record per node during smoke.
