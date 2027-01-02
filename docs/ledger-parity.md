# Ledger parity — L2 applyTx golden corpus vs Haskell

Slice 13. The conformance corpus lives in
`conformance/vectors/ledger.goldens.json` (32 cases, schema `hydra-ts/ledger-goldens/1`).
The frozen slice-03 `conformance/vectors/ledger.json` remains inputs-only; its five
`hydra-tx/golden` Conway txs are ported into this file as result vectors.

- Upstream pin: `cardano-scaling/hydra` @ `343292628ec5f2b0c4306e108378cc46b906b525`
  (hydra-node 2.5.0); every path below is at that commit unless marked external.
- Vector integrity: `conformance/vectors/SHA256SUMS` extends with
  `conformance/vectors/ledger.goldens.json`; `bun run vectors:check` verifies it.
- Gate: `bun test tests/ledger.golden.test.ts --timeout 60000` (reads the frozen JSON,
  decodes each `txCborHex`/`outCborHex`, runs TS `applyTx`, and compares the exact
  resulting UTxO or rejection class).
- Generator: `LEDGER_GOLDEN_UPDATE=1 bun test tests/ledger.golden.test.ts` rewrites the
  vector file with keys sorted lexicographically, 2-space indent, trailing newline.
  Normal runs only read it.

## How expected results were produced

This host has no GHC/cabal/nix and the published image ships only `hydra-node`, not
`hydra-tx` (see `docs/ref-harness.md`), so no executed Haskell dumper exists. Expected
results are **derived from the pinned Haskell rules**, never computed by calling
`src/ledger/applyTx.ts`:

- UTxO deltas: `Hydra.Ledger.Cardano.applyTx` returns `Right (withoutTxInputs tx utxo <>
  produced)` on success and `Left (tx, ValidationError)` (input set unchanged) on failure.
- Phase-2-valid vs phase-2-invalid produced sets: `Hydra.Tx.IsTx` `utxoFromTx` /
  `withoutTxInputs` — `Phase2Valid` spends body inputs and produces body outputs;
  `Phase2Invalid` spends collateral inputs and produces only `collOuts` (collateral return
  at index `outputs.length`).
- Hydra post-ledger checks: reused `TxIn` output names and unrepresentable Byron outputs,
  checked after cardano-ledger rules pass (`Hydra.Ledger.Cardano.applyTx` lines 99–111).
- Rejection classes: cardano-ledger Conway UTXO/UTXOW rule constructors and validity
  boundaries (null `validityIntervalStart`, exclusive `ttl`).

The generator only encodes fixture inputs and the structural rule result; it never calls
the implementation under test. The test then decodes the frozen JSON and exercises the
implementation against it.

## Test classes and Haskell sources

| Class | Cases in `ledger.goldens.json` | Expected result | Haskell source @ `3432926…` |
|---|---|---|---|
| `open-head` (9) | `payment-valid`, `payment-chained-spend`, `ttl-boundary-valid`, `ttl-boundary-expired`, `validity-start-not-yet-valid`, `missing-vkey-witness`, `invalid-vkey-signature`, `unbalanced-value`, `byron-output-unrepresentable` | accepted delta = inputs removed + outputs added; rejections `validity_expired`, `validity_not_yet_valid`, `missing_witness`, `invalid_witness_signature`, `unbalanced_value`, `unrepresentable_output` | `hydra-node/src/Hydra/Ledger/Cardano.hs` `applyTx` (lines 81–123), `withLedgerState`; `hydra-node/test/Hydra/Ledger/CardanoSpec.hs` `appliesValidTransaction`, `rejectsUnwitnessedTransaction` (line 514), unsupported Byron output (line 360); cardano-ledger Conway `UTXO`/`UTXOW` (`OutsideValidityIntervalUTxO`, `BadInputsUTxO`, `MissingVKeyWitnessesUTXOW`, value conservation) |
| `decommit/decrement` (2) | `decommit-multi-output-payout`, `decrement-asset-burn` | accepted deltas: multi-input/multi-output payout; native-policy burn with mint value conservation | `Hydra.Ledger.Cardano.applyTx` (`withoutTxInputs <> produced`, line 111); `Hydra.Tx.IsTx.utxoFromTx` (line 122) / `applyTxTo` (line 153); cardano-ledger Conway `UTXO` value conservation with `mint`; `Hydra.Tx.Decrement` / `Hydra.Tx.Increment` shapes (L1 leg builders are slice 17) |
| `deposits` (4) | `stake-registration-deposit-valid`, `stake-registration-deposit-unbalanced`, `drep-registration-deposit-valid`, `reused-output-name` | accepted deltas with `stakeAddressDeposit`/`drepDeposit` moved to produced; `unbalanced_value`; `reused_output_name` from Hydra post-check | cardano-ledger Conway certificate/UTXO rules (`RegistrationDeposit` → `stakeAddressDeposit`, `RegistrationDrep` → `drepDeposit`); `Hydra.Ledger.Cardano.applyTx` reused-output-name post-check (lines 99–105) and its comment that a deposit names its outputs (line ~487 of `CardanoSpec.hs`); `Hydra.Tx.IsTx.applyTxTo` |
| `script-valid` (2) | `pass-isvalid-true` (Phase2Valid), `fail-isvalid-false-phase2invalid` (Phase2Invalid) | passing script `is_valid=true`: inputs spent, outputs produced, collateral untouched; failing script `is_valid=false`: collateral spent, `collateralReturn` produced at index `outputs.length`, script input kept | `Hydra.Ledger.Cardano.applyTx`; `Hydra.Tx.IsTx.utxoFromTx` lines 122–125 (`Phase2Invalid -> collOuts`) and `withoutTxInputs` lines 144–151; `Hydra.Tx.IsTxSpec.hs` `requiredInputs` collateral/return assertions; `hydra-node/test/Hydra/Ledger/CardanoSpec.hs` `checkScriptPayment` (lines 444, 375–377, dummy validator always-pass / always-fail analog) |
| `script-invalid` (3) | `fail-isvalid-true-validation-tag-mismatch`, `pass-isvalid-false-validation-tag-mismatch`, `missing-collateral` | rejected `script_failed` (ValidationTagMismatch), `validation_tag_mismatch` (PassedUnexpectedly), `missing_collateral` (Plutus scripts without collateral) | cardano-ledger Conway `UTXOW` `ValidationTagMismatch` / collateral rules; `Hydra.Ledger.Cardano.applyTx`; `hydra-node/test/Hydra/Ledger/CardanoSpec.hs` `checkScriptPayment` |
| `min-utxo-boundary` (3) | `at-min-utxo-accepted`, `below-min-utxo-rejected`, `hydra-zero-cost-1-lovelace` | `coinsPerUTxOByte*(160+serialized output size)` exact boundary passes at 4310; one lovelace below rejects `min_utxo_violation` (`BabbageOutputTooSmallUTxO`); Hydra `utxoCostPerByte=0` disables min-UTxO so 1 lovelace passes | cardano-ledger Babbage `BabbageOutputTooSmallUTxO` / `ensureMinCoinTxOut` (`minUTxOValue` from serialized output bytes); slice-10 Hydra params zero `utxoCostPerByte` (`HydraNode.preparePParams` zeroing; cluster config 4310 kept) |
| `ref-scripts` (4) | `native-ref-script-satisfies-spend`, `native-script-missing-witness`, `native-ref-script-unsatisfied`, `ref-script-over-200kb-limit` | accepted native-script reference spend with reference input kept; `missing_script_witness`; `native_script_failed` (`ScriptWitnessNotValidatingUTXOW`); `reference_script_too_big` (`ConwayTxRefScriptsSizeTooBig`, 204800 B limit) | `hydra-node/test/Hydra/Ledger/CardanoSpec.hs` reference-script / native-script spend behaviour (`checkScriptPayment` `unrelated`/`reference` inputs); cardano-ledger Conway `UTXOW` native script evaluation and `ConwayTxRefScriptsSizeTooBig`; `Hydra.Ledger.Cardano.applyTx` (ref input kept, not spent) |
| `hydra-tx-golden` (5) | `hydra-tx-golden-sample-1..5` (port of `ledger.json` inputs-only corpus) | all `unknown_input` (`BadInputsUTxO`) on the empty UTxO with empty delta and `missingCount` = unique touched inputs | `hydra-tx/golden/ReasonablySized (Tx ConwayEra).json` (exact tx ids/cbor); cardano-ledger Conway `UTXO` `BadInputsUTxO`; `Hydra.Ledger.Cardano.applyTx` returns input UTxO unchanged on `Left` |

Fixture construction helpers in `tests/ledger.golden.test.ts`:

- deterministic keys: seed `0x07`×32 → alice key hash `blake2b_224(vkey)` → testnet key
  address A; seed `0x09`×32 → B;
- script cases use compiled UPLC dummy validators analogous to
  `Hydra.Contract.Dummy.dummyValidatorScript` (always succeeds) and
  `dummyValidatorScriptAlwaysFails` (always fails), with V3 cost model from
  `contracts/genesis/protocol-parameters-dijkstra.json` and Hydra `maxTxExecutionUnits`;
- `decrement-asset-burn` uses a native `sig` policy script so the mint is witnessed by
  the policy script and a valid A signature;
- certificate fixtures use `CertificateType.RegistrationDeposit` (deposit 2 000 000) and
  `RegistrationDrep` (coin 500 000 000) with `certificateFromCertificateLike`;
- min-UTxO boundary uses the fixed point of `coinsPerUtxoByte*(160 + output size)` at
  `utxoCostPerByte = 4310` and stores the exact `min` in `expect.errorDetails`.

## Independent oracle cross-check (gerolamo)

Phase-1 cases were cross-checked against an independent implementation: gerolamo
`consensus/rules/txRules.ts` `evaluateTxRules` (mempool-phase Conway rules) at local
checkout `/media/bakon/data/Dev/HarmonicLabs/gerolamo` @ `22333ce`. The check decoded the
frozen vectors, resolved UTxO entries, verified vkey witnesses into `provenKeys`, and
compared accept/reject outcomes. The five `script-*` cases were excluded because
`evaluateTxRules` does not execute Plutus scripts; the two Hydra post-check cases
(`byron-output-unrepresentable`, `reused-output-name`) were compared explicitly as L1-only
rules (gerolamo accepts, Hydra wrapper rejects).

Result (2026-12-31): `TOTAL 27 AGREE 27 DIFF 0` — no golden output disagrees with both
cardano-ledger and gerolamo rules; no `needs-decision` flagged.

## Accepted divergences (with evidence)

1. **Hydra post-ledger checks are intentionally extra.** Gerolamo `evaluateTxRules` passes
   `byron-output-unrepresentable` and `reused-output-name`; TS `applyTx` rejects them
   because `Hydra.Ledger.Cardano.applyTx` checks them after cardano-ledger rules
   (`hydra-node/src/Hydra/Ledger/Cardano.hs` lines 99–111, `CardanoSpec.hs` lines 360 and
   496). Oracle log shows `gerolamo=pass expected=unrepresentable_output` /
   `expected=reused_output_name`. This is parity with hydra-node, not with L1 mempool.
2. **Staged short-circuit vs failure aggregation.** Gerolamo accumulates every rule
   failure (e.g. below-min output also reports `value not conserved`; the ported hydra-tx
   goldens on the empty UTxO also report missing witnesses, script, datum and fee
   failures). TS `applyTx` returns the first failing stage's class, which the vectors
   freeze (`min_utxo_violation`, `unknown_input`). Both agree on accept/reject; only the
   reported class subset differs. Evidence: oracle log for
   `below-min-utxo-rejected` (`output 0 below min UTxO: 849069 < 849070`) and
   `hydra-tx-golden-sample-3` (multiple failures).
3. **Witness error split.** Gerolamo's `provenKeys` view treats a present-but-invalid
   signature as a missing vkey witness (`missing vkey witness for 1 key(s)`), while TS
   separates presence (`missing_witness`, `MissingVKeyWitnessesUTXOW`) from verification
   (`invalid_witness_signature`, `InvalidWitsUTXOW`). Both reject; the vector class is the
   finer one (`invalid-vkey-signature`). Evidence: oracle log for
   `open-head/invalid-vkey-signature` vs `open-head/missing-vkey-witness`.
4. **Error text surface.** Vectors freeze the canonical class code (`rule === class`),
   while hydra-node's `ValidationError` carries `show` of the ledger constructor. TS
   messages prefix the Haskell constructor names where clients match them
   (`BadInputsUTxO`, `MissingVKeyWitnessesUTXOW`, `InvalidWitsUTXOW`,
   `OutsideValidityIntervalUTxO`, `BabbageOutputTooSmallUTxO`,
   `ConwayTxRefScriptsSizeTooBig`, `ValidationTagMismatch`, `MissingScriptWitnessesUTXOW`,
   `ScriptWitnessNotValidatingUTXOW`); `unbalanced_value` uses value-conservation wording
   (`value not conserved: ...`) rather than the Haskell `ValueNotConservedUTxO` show
   string. Evidence: `tests/applytx.phase1.test.ts` assertions and oracle failure strings
   above.
5. **Phase-2 evaluation is not in gerolamo's mempool rules.** `script-valid` and
   `script-invalid` expected outcomes are derived from `Hydra.Tx.IsTx` phase validity and
   `CardanoSpec.checkScriptPayment` (dummy scripts), and the exact Plutus-machine cost
   model/exUnits parity is separately locked by slice 12's preview fixtures in
   `tests/applytx.phase2.test.ts` (`evaluateTxScripts` exact golden units). Gerolamo
   `evaluateTxRules` only sees script witnesses/collateral presence and is not compared to
   script execution results.
