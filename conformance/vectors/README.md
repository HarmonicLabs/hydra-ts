# Frozen golden vectors (`conformance/vectors/`)

Frozen at `cardano-scaling/hydra` commit
`343292628ec5f2b0c4306e108378cc46b906b525` (hydra-node **2.5.0**, 2026-12-30).
Later slices compare byte output against these files; the bytes never change after slice 03
(POLICY protects `conformance/vectors/`). Only slice 13 may append `ledger*.json` payload
vectors and extend `SHA256SUMS`.

Integrity: `SHA256SUMS` lists every JSON vector file under this directory (the 14 slice-03
files, including `ref-harness/`). Slice 13 may append `conformance/vectors/ledger*.json` vectors
and extend `SHA256SUMS`; appended ledger files are exempt from the row check below. Verify from
the repo root:

```bash
sha256sum -c conformance/vectors/SHA256SUMS
bun run vectors:check
```

See `docs/vectors.md` for field-level schemas, the API validation rules, and the decisions
behind the non-harvested classes.

## Vector files: generator + pinned Haskell commit

Every row records the generator command that produced the bytes and the pinned upstream
Haskell commit. The base ref-harness command is `bash scripts/ref/run.sh --selftest`
(Docker `hydra-node` `--hydra-script-catalogue` oracle + vendored hash-locked upstream
artifacts); `bun conformance/vectors/generate.ts` then emits/refreshes the top-level files
from `scripts/ref/upstream/`.

| File | Class | Generator command | Pinned Haskell commit |
|---|---|---|---|
| `conformance/vectors/wire.json` | wire CBOR goldens (56 `*.cbor` files, exact bytes) | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/api.json` | upstream JSON goldens (55 files) with ClientInput/ServerOutput coverage metadata | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/keys.json` | Hydra key fixtures, text envelopes, deterministic Ed25519 signatures | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/snapshot-sig.json` | snapshot signable preimages + Ed25519 signatures | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/acc.json` | accumulator commitment goldens (5 `goldenCases`, exact copy) | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` (copy of `ref-harness/commitments.json`) | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/proofs.json` | membership proofs for fixed UTxO/element sets + 30-point CRS G2 datum | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ledger.json` | fixed Conway tx corpus (inputs only; exact copy) | `bash scripts/ref/run.sh --selftest` then `bun conformance/vectors/generate.ts` (copy of `ref-harness/ledger.json`) | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/api-json.json` | ref-harness JSON emission (`json` class) | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/cbor.json` | ref-harness CBOR emission | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/commitments.json` | ref-harness accumulator commitments | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/ledger.json` | ref-harness ledger corpus (inputs only) | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/manifest.json` | ref-harness manifest (byte counts + sha256 of emitted files) | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/script-catalogue.json` | hydra-node image `--hydra-script-catalogue` oracle | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |
| `conformance/vectors/ref-harness/signatures.json` | ref-harness signature/wire JSON harvest | `bash scripts/ref/run.sh --selftest` | `343292628ec5f2b0c4306e108378cc46b906b525` |

## Sources per class (all at the pinned commit)

- **wire.json**: `hydra-node/golden/**/*.cbor` — 56 files emitted by Haskell `goldenCBOR`
  (`serialize' @[a]` over fixed-seed QuickCheck samples). Byte-exact base64 + sha256 entries.
- **api.json**: `hydra-node/golden/**/*.json` — 55 files; `ClientInput/*.json` (10/10 schema
  types), `ServerOutput/*.json` (32/33 types; `InvalidInput.json` does not exist upstream at
  this commit — see `coverage.server_output_missing_types`), `Message/*.json` (4), Greetings
  and core type goldens. ServerOutput golden samples are untimed; API JSON validation overlays
  deterministic `seq`/`timestamp` envelope fields from `server_output_envelope_overlay`.
- **keys.json**: derived from `Hydra.Tx.Crypto.Signature.generateSigningKey` at the pinned
  source (seed string → SHA-256 → Ed25519 keypair) and `Hydra.Tx.Crypto.sign` (RFC 8032).
  Cross-check from `hydra-node/test/Hydra/CryptoSpec.hs:68`: `generateSigningKey "alice"`
  derivation key starts `d5bf4a3fcce717b03`; the generated fixture's vkey
  `d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac4` matches it.
  Text envelope types match upstream `HydraSigningKey_ed25519` /
  `HydraVerificationKey_ed25519` and `5820` CBOR wrapping.
- **snapshot-sig.json**: derived from `hydra-tx/src/Hydra/Tx/Snapshot.hs`
  `getSignableRepresentation` + `Hydra/Tx/Snapshot/Encoding.hs` (`encodeBytes`/`encodeNumber`
  = Plutus Data CBOR of `toBuiltin`) and `hydra-plutus/src/Hydra/Contract/Util.hs`
  `hashTxOuts` empty hashes, signed
  with deterministic keys from `keys.json`. Three cases (empty pending snapshot, pending
  deposit tx id, synthetic distinct 32-byte hashes); each case carries the explicit hash
  fields, the exact preimage bytes, and the deterministic Ed25519 signature/verifier.
- **acc.json / ledger.json**: exact copies of `ref-harness/commitments.json` and
  `ref-harness/ledger.json` (kept byte-identical so old tests and new vector globs agree).
- **proofs.json**: derived from `hydra-tx/src/Hydra/Tx/Accumulator.hs`
  `createMembershipProof`/`createCRSG2Datum` semantics: `getPolyCommitOverG1 subset fullAcc
  crs` removes each subset occurrence from the accumulator and commits the remaining roots over
  G1; `createCRSG2Datum 30` serialises the first 30 G2 points as Plutus `DataList` of `DataB`.
  Every proof case is checked with the on-chain pairing identity
  `e(commitment, G2) = e(proof, P_S(τ)·G2)` using `@harmoniclabs/crypto` `finalVerify`; cases
  include raw elements, fixed UTxO outputs (4 outputs, subset of 2), and duplicate outputs.

## Decisions / missing inputs (not hand-written)

- **No Haskell toolchain on this box** (no `ghc`/`cabal`/`stack`/`nix`; `hydra-tx` container
  tag pull denied). The ref harness therefore harvests only upstream hard-coded golden
  artifacts. `keys.json`, `snapshot-sig.json`, and `proofs.json` are deterministic derivations
  from the pinned Haskell source rules with the cross-checks above, **not** outputs of an
  executed Haskell dumper. Their bytes are computed by the standalone reference helpers in
  `conformance/vectors/reference.ts` (only external `@harmoniclabs/crypto` /
  `@harmoniclabs/plutus-data` primitives; no imports from `src/**`), and `vectors.test.ts`
  re-checks the frozen bytes without importing `src/**` either. Exact missing input for a pure
  Haskell-oracle regeneration: `ghc` + `cabal` (or `nix`) with `hydra-tx` dependencies at commit
  `343292628ec5f2b0c4306e108378cc46b906b525`, or a runnable `hydra-tx` binary built from that
  tree; target commands: `Hydra.Tx.Crypto.sign` over `Hydra.Tx.Snapshot.getSignableRepresentation`,
  `Hydra.Tx.Accumulator.createMembershipProof` / `createCRSG2Datum`, and
  `Hydra.Tx.Crypto.generateSigningKey`.
- **`ledger.json` is inputs-only; applyTx result/exUnits vectors are not generated here.**
  Upstream ledger tests are property-based (`applyTxWithFullValidation`, `evaluateTx`), so no
  hard-coded expected bytes exist to harvest. Exact missing input: the same Haskell dumper
  (`hydra-tx` at `3432926…`) or `hydra-tx` CLI, emitting `applyWithFullUTxO` results and
  `evaluateTx` exUnits for the 5 Conway corpus txs. Slice 13 is allowed to append
  `conformance/vectors/ledger*.json` and extend `SHA256SUMS` once that dumper exists; do not
  hand-write expected result bytes.
- **`ServerOutput/InvalidInput.json` absent upstream** at the pinned commit; `api.json`
  records it under `coverage.server_output_missing_types`. `ServerOutput/InvalidInput.cbor`
  is present in `wire.json`/`cbor.json`.
