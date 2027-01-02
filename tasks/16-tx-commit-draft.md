# 16-tx-commit-draft — Draft Commit tx (/commit endpoint builder)

> One slice = one branch = one PR.

**Status:** done
**Size:** M
**Depends on:** `After #15`

## Task

Port the commit tx construction: CommitSimple/CommitFull requests — add the commit output (locked at the head address, min UTxO + datum), wrap an optional blueprint tx, change address, signer selection; the client submits it. Return the draft tx CBOR as the API expects; datum/redeemer CBOR equals golden vectors; test blueprint (full) path and simple path.

## Asked vs inferred

- **Asked explicitly:** clients commit via drafted txs through /commit; the node must produce exactly the bytes the scripts expect.
- **Inferred:** commit tx is a client-submitted L1 tx; node only drafts it; uses buildooor + wallet info from chain context.
- **Out of scope:** no API server (34); no submission.

## Acceptance

1. `bun test tests/tx.commit.test.ts` exits 0; commit datum CBOR equals golden; both request shapes covered.
2. a commit below min-UTxO boundary fails with a named error; full-blueprint path preserves blueprint inputs/outputs.
3. tx size/exunits for the fixture match golden or are reported.

## Files

- `src/tx/commitDraft.ts`
- `src/tx/commitDatum.ts`
- `tests/tx.commit.test.ts`

Must not touch: contracts/**, conformance/vectors/**.

## Gate

- `types: bun x tsc --noEmit -p tsconfig.json`
- `unit: bun test tests/tx.commit.test.ts --timeout 60000`

## Research

- `hydra-tx BlueprintTx.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-tx/src/Hydra/Tx/BlueprintTx.hs`
- `HTTPServer handleDraftCommitUtxo = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-node/src/Hydra/API/HTTPServer.hs`
- `Contract Commit.hs = https://raw.githubusercontent.com/cardano-scaling/hydra/343292628ec5f2b0c4306e108378cc46b906b525/hydra-plutus/src/Hydra/Contract/Commit.hs`

## Loaded skills

- `buildooor-tx-building`
- `cardano-l2-kernel-development`

## Decisions for the human

None open — SPEC.md is the contract; raise needs-decision with evidence if anything contradicts it.

