# Golden vectors (`conformance/vectors/`)

Standing goal slice 03. The corpus freezes byte-level answers for the Hydra protocol/API/
accumulator/ledger work that later slices implement, so every later implementation is checked
against bytes fixed before the code exists.

- Upstream pin: `cardano-scaling/hydra` @ `343292628ec5f2b0c4306e108378cc46b906b525`
  (hydra-node 2.5.0). All paths below are at that commit.
- Frozen root: `conformance/vectors/` (POLICY protected; later slices only read it).
- Generator: `bash scripts/ref/run.sh --selftest` (Docker catalogue + vendored harvest into
  `ref-harness/`), then `bun conformance/vectors/generate.ts` (top-level files + `SHA256SUMS`).
  Per-file generator commands and commits are tabulated in `conformance/vectors/README.md`.
- Standing check: `bun run vectors:check` (runs `conformance/vectors.test.ts`).
- Checksum check: `sha256sum -c conformance/vectors/SHA256SUMS` (from repo root).
- `SHA256SUMS` covers every `.json` file under `conformance/vectors/` (the 14 slice-03 files,
  including `ref-harness/*`; slice 13 may append `ledger*.json` and extend `SHA256SUMS`).
  `README.md`, `generate.ts`, `reference.ts`, and `SHA256SUMS` itself are not self-checksummed.

## Layout and file contracts

Top-level files are the curated per-class corpus; `ref-harness/` is the raw slice-02 reference
emission (kept untouched and byte-for-byte consistent where copied). JSON files use sorted keys,
2-space indent, trailing newline, and no timestamps.

### `wire.json` — wire CBOR goldens

56 entries, one per upstream `hydra-node/golden/**/*.cbor` file (including `Message.cbor`,
`Signed.cbor`, `Snapshot.cbor`, `ConfirmedSnapshot.cbor`, `HeadId.cbor`, `Party.cbor`,
`HeadParameters.cbor`, `SnapshotNumber.cbor`, `SnapshotVersion.cbor`, `ClientInput.cbor`,
`ServerOutput.cbor`, etc.). Each entry:

```json
{ "path": "hydra-node/golden/Message.cbor", "bytes": 15966, "sha256": "…", "base64": "…" }
```

The decoded bytes are the exact upstream `serialize' @[a]` output (a CBOR list of QuickCheck
samples generated with fixed seed 42). `base64` is the exact file byte content; `sha256`
matches `scripts/ref/upstream.lock.json`. Use `wire.json` for byte-equality encode tests and
for roundtrip decode tests. The same 56 files also exist in `ref-harness/cbor.json`.

### `api.json` — API JSON golden samples

55 entries, one per upstream `hydra-node/golden/**/*.json` file. Each entry carries `path`,
`bytes`, `sha256`, `base64`, plus `kind` (`ClientInput`, `ServerOutput`, `Message`, `Greetings`,
`CoreType`) and `type` (file stem). The raw file object has `samples`, `seed` (exact upstream
bytes are in `base64`).

Coverage metadata:

- `coverage.client_input_schema_types` = 10 `ClientInput` variants from
  `contracts/api.yaml#/components/schemas/ClientInput`; all 10 are present as
  `ClientInput/<Type>.json` (`client_input_missing_types: []`).
- `coverage.server_output_schema_types` = 33 variants from `ServerOutput`; 32 present as
  `ServerOutput/<Type>.json`, missing `InvalidInput` (no `ServerOutput/InvalidInput.json`
  upstream at this pin; `InvalidInput.cbor` exists in the cbor group).
- **Envelope overlay**: upstream `ServerOutput` golden samples are untimed values (no `seq` or
  `timestamp`); the API JSON wire shape (`TimedServerOutput` JSON) merges `seq` and `timestamp`
  into the same object. Validation therefore adds the deterministic fields from
  `server_output_envelope_overlay` (`seq: 0`, `timestamp:
  "1864-05-08T05:28:53.992054083031Z"`) before validating against
  `components.schemas.ServerOutput`. ClientInput samples validate raw against
  `components.schemas.ClientInput` (and the named type schema). `Greetings/Greetings.json`
  validates raw against `Greetings`.

`conformance/vectors.test.ts` performs this validation with a small dependency-free JSON-schema
walker implementing the keywords `contracts/api.yaml` uses (`$ref`, `type`, `enum`, `oneOf`,
`allOf`, `anyOf`, `not`, `properties`, `required`, `additionalProperties`, `propertyNames`,
`patternProperties`, `items`, `minimum`, `maximum`, `minItems`, `maxItems`, `minProperties`,
`pattern`, `format=date-time`, `contentEncoding=base16`).

### `keys.json` — Hydra key fixtures + Ed25519 signatures

Derived from `Hydra.Tx.Crypto.Signature`:

- `generateSigningKey seedString`: `SHA256(seedString)` gives the 32-byte Ed25519 seed;
  `rawSerialiseSignKeyDSIGN` = those seed bytes. `HydraSigningKey_ed25519` text envelopes
  wrap the 32 bytes as `5820…`; `HydraVerificationKey_ed25519` similarly wraps the 32-byte
  Ed25519 public key.
- `deriveParty` is the verification key bytes (32 bytes), JSON shape `{ "vkey": "<hex>" }`.
- `sign` is deterministic RFC 8032 Ed25519 over the message bytes; `verify` returns true.
- Keys included: `alice`, `bob`, `carol`, `zcarol` (the pinned `Test.Hydra.Tx.Fixture`
  constants use `alice`/`bob`/`zcarol`; hydra-cluster uses `alice`/`bob`/`carol`).
- `derivation_evidence` records the upstream CryptoSpec assertion that
  `generateSigningKey "alice"` has vkey prefix `d5bf4a3fcce717b03`; the generated key's vkey
  `d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac4` matches.
- `signatures` contains 8 deterministic entries: shared message `hydra-ts/vector/shared`
  signed by each key, plus per-key message `hydra-ts/vector/<name>` signed by that key. Fields:
  `key`, `message_utf8`, `message_hex`, `signature_hex`. Tests must reproduce `signature_hex`
  and verify with `party.vkey`.

### `snapshot-sig.json` — snapshot signing preimages and signatures

Derived from `Hydra.Tx.Snapshot.getSignableRepresentation` and `Hydra.Tx.Snapshot.Encoding`
(`encodeBytes`/`encodeNumber` = `serialise . toData . toBuiltin`, i.e. Plutus Data CBOR).
Preimage order:

1. `encodeBytes(headIdBytes)` (`58 1c` + 28 bytes for a policy-id HeadId)
2. `encodeNumber(version)` (CBOR `DataI`)
3. `encodeNumber(number)`
4. `encodeBytes(accumulatorHash)` (32 bytes, `blake2b_256` of compressed G1 commitment)
5. `encodeBytes(appliedAccumulatorHash)`
6. `encodeBytes(decommitOutputsHash)` (`hashTxOuts` over `utxoToDecommit`)
7. `encodeBytes(commitOutputsHash)` (`hashBytes (hashTxOuts utxoToCommit <> txIdBytes)`,
   where `hashBytes` = `sha2_256`)

Three cases:

- `empty-pending-snapshot` (signer alice): 28-byte headId, version 0, number 1, empty
  accumulators and pending sets. `accumulatorCommitmentG1CompressedHex` is the empty
  accumulator generator commitment; `accumulatorHashHex` is `blake2b_256` of it;
  `decommitOutputsHashHex = sha2_256(empty) = e3b0c442…`; `commitOutputsHashHex =
  sha2_256(e3b0c442…) = 5df6e0e2…`. Preimage length 168 bytes.
- `pending-deposit-snapshot` (signer bob): adds deposit tx id
  `sha256("hydra-ts/deposit-tx-id")`; `commitOutputsHash` appends its 32 raw bytes before
  `sha2_256`.
- `synthetic-hash-fields` (signer zcarol): distinct 32-byte fill values for the four hash
  fields and headId 28 bytes; no UTxO fixtures, locks preimage assembly independent of
  accumulator recomputation.

Each case has `headIdHex`, `version`, `number`, the four `…HashHex` values,
`signablePreimageHex`/`signablePreimageBytes`, `expectedParty`, `signer`, `signatureHex`.
Tests reconstruct the preimage from fields, check bytes and verify the signature against
`expectedParty.vkey`. `AckSn.signed` is the same signature over this preimage (the AckSn
signature type is `Signature (Snapshot tx)`).

### `acc.json` — accumulator commitment goldens

Exact byte-for-byte copy of `ref-harness/commitments.json` (5 `goldenCases` parsed from
hard-coded `hydra-tx/test/Hydra/Tx/AccumulatorSpec.hs` lines 274–281 at the pin):

- `0 elements` → `97f1d3a7…` (generator point)
- `1 element` (`element-1`) → `b59c0b5a…`
- `3 elements with a duplicate` (`element-1`,`element-2`,`element-1`) → `932422a8…`
- `100 elements` (`element-1..100`) → `ac3b3c2a…`
- `1000 elements` → `…`

Each case carries `elements` (UTF-8 strings), `elementsBytesHex` (UTF-8 bytes), and
`expectedG1CompressedHex` (48-byte compressed G1 commitment). The Haskell oracle is the
upstream golden array; elements are the Haskell `goldenElements` strings
(`element-1`…). Tests in slice 08 consume this file via `conformance/vectors/acc*.json`.

### `proofs.json` — membership proofs + CRS G2 datum

Derived from `Hydra.Tx.Accumulator.createMembershipProof` = `getPolyCommitOverG1 subset fullAcc
crs`:

- `processElements`: check each subset element exists in the full accumulator and remove one
  occurrence per element;
- collect roots `int(blake2b_224(element))` for the remaining occurrences;
- commit `∏(x + root)` over the first `remainingCount + 1` monomial G1 CRS points; the result
  is the 48-byte compressed G1 proof.

Cases (each includes `fullElementsBytesHex`, `subsetElementsBytesHex`,
`fullAccumulatorCommitmentG1CompressedHex`, `proofG1CompressedHex`, `proofBytesHex`,
`crsG1PointCount`, `remainingElementCount`, `pairingIdentity`):

1. `raw-elements subset 1/4/6 of 6`: raw UTF-8 elements (same encoding as upstream
   `AccumulatorSpec`).
2. `fixed-utxos 4 outputs subset outputs 1 and 3`: deterministic testnet enterprise outputs
   matching the `genUTxOWithSimplifiedAddresses` shape: for `i = 0..3`, TxOutRef
   `0xa0+i`×32 `#i`; address `Address.testnet(Credential.keyHash(0x10+i)`)`; value
   `1_000_000 + i*100_000` lovelace. `utxoSet`/`subsetUtxos` carry the `utxoRecipe` fields;
   `fullElementsBytesHex` are `utxoToElement(TxOut)` values (`sha2_256(serialiseData TxOut)`).
3. `duplicate-utxo-output remove one occurrence`: two distinct TxIns resolving to the same
   TxOut; the subset removes one occurrence; proof commits the remaining one.

`missing_element_case` gives full `element-1`,`element-2`, subset `element-3`, and the
expected error substring `Element not found in accumulator` (matching Haskell `processElements`
`Left` message prefix). No expected bytes for this error case.

`crs_g2_datum`:

- `count`: 30 (`Hydra.Contract.KZGParameters.defaultItems = 30`);
- `compressedPointsHex`: first 30 G2 points from `contracts/trusted_setup.json` `g2_monomial`;
- `datumScriptDataCborHex`: Plutus Data CBOR of `DataList` of 30 `DataB` 96-byte points
  (`createCRSG2Datum 30` = `TxOutDatumInline … toScriptData (bls12_381_G2_uncompress <$>
  crsG2Points 30)`; serialises as a `DataList` of indefinite-chunked bytes, 3062 bytes here).
- `hashCRSDatumBlake2b256Hex`: `blake2b_256` of concatenated compressed points
  (`Hydra.Contract.Head.hashCRSDatum`).

The pairing identity checked on every sample at generation time (and in tests):

```
e(commitment, G2) == e(proof, P_S(τ)·G2)
```

where `P_S(τ)·G2` is MSM over `crs.g2Monomial` with the polynomial coefficients of
`∏(x + s_i)` for the subset scalars `s_i = blake2b_224(element_i)`.

### `ledger.json` — fixed Conway tx corpus (inputs only)

Exact copy of `ref-harness/ledger.json`: 5 Conway-era transactions from
`hydra-tx/golden/ReasonablySized (Tx ConwayEra).json` with `txId`, `type`, `cborHex`, plus
base64 of the exact upstream file and its sha256. **Inputs only** — expected
`applyTxWithFullValidation` results and `evaluateTx` exUnits are not present (upstream tests
are property-based). Slice 13 may add `conformance/vectors/ledger*.json` result vectors and
extend `SHA256SUMS` when the Haskell dumper/binary is available.

### `ref-harness/`

Raw slice-02 output (generated by `bash scripts/ref/run.sh --selftest`): `manifest.json`
lists byte counts/sha256 of `api-json.json`, `cbor.json`, `commitments.json`, `ledger.json`,
`script-catalogue.json`, `signatures.json`. `manifest.json` itself is covered by top-level
`SHA256SUMS`. Do not hand-edit.

## Validation and checks

`bun run vectors:check` runs `conformance/vectors.test.ts`, which:

1. discovers all `.json` files under `conformance/vectors/` and asserts each one is listed
   exactly once in `SHA256SUMS`, then spawns `sha256sum -c conformance/vectors/SHA256SUMS`
   and requires exit 0;
2. parses every JSON file (including `ref-harness/*`), verifies top-level `upstream_commit`
   equals the pinned commit where present, and verifies `ref-harness/manifest.json` matches
   the emitted file bytes;
3. loads `contracts/api.yaml` and validates every `ClientInput`/`ServerOutput`/`Greetings`
   sample in `api.json` against the referenced schemas (with the ServerOutput overlay) and
   checks coverage/missing metadata;
4. recomputes and verifies Hydra key fixtures/signatures, snapshot preimages/signatures, and
   membership-proof bytes + pairing identity + CRS datum bytes using the standalone
   `conformance/vectors/reference.ts` helpers (no `src/**` imports);
5. checks `conformance/vectors/README.md` names every slice-03 vector file, the pinned commit,
   and a generator command for each row (future `ledger*.json` appended by slice 13 are exempt).

## Decisions / missing inputs (never hand-written expected bytes)

- **Haskell dumper absent.** This host has no `ghc`/`cabal`/`stack`/`nix`; the published
  `ghcr.io/cardano-scaling/hydra-node:2.5.0` image ships only `hydra-node` (no `hydra-tx`),
  and `ghcr.io/cardano-scaling/hydra-tx:2.5.0` tag pull was denied. Missing input for exact
  Haskell execution of `keys.json`/`snapshot-sig.json`/`proofs.json`: GHC+cabal (or nix)
  with `hydra-tx` dependencies at `343292628ec5f2b0c4306e108378cc46b906b525`, or a runnable
  `hydra-tx` binary built from that tree. Those files here are deterministic derivations from
  the pinned source rules, computed by the standalone reference helpers in
  `conformance/vectors/reference.ts` (external library primitives only; no `src/**` imports)
  and cross-checked as follows:
  - key derivation matched the upstream CryptoSpec vkey prefix assertion;
  - Ed25519 signatures verified with `verifyEd25519Signature_sync`;
  - membership proofs verified with the on-chain pairing identity via
    `@harmoniclabs/crypto` `bls12_381_finalVerify`;
  - snapshot preimage is the deterministic serialiseData concatenation of the seven
    `Hydra.Tx.Snapshot.Encoding` fields; Ed25519 verification proves the signature matches that
    preimage, not conformance to Haskell's encoder (byte-exact conformance remains source-rule
    derived pending a Haskell dumper).
- **`ledger.json` applyTx/evaluateTx results** are the remaining vector class not generated
  here. Missing input: the same Haskell dumper or `hydra-tx` CLI; slice 13 is explicitly
  allowed to add `ledger*.json` vectors. Do not hand-write expected result bytes.
- **API gap**: `InvalidInput` JSON sample is absent upstream at this pin; documented in
  `api.json.coverage.server_output_missing_types`. Its CBOR bytes are present in `wire.json`.
