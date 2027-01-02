/**
 * Hydra L2 applyTx phase-1 (slice 11) — Conway UTxO/UTXOW rules minus phase-2.
 *
 * Mirrors `Hydra.Ledger.Cardano.applyTx` (hydra-node 2.5.0, pinned at
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525):
 *
 *   - the transaction is validated with cardano-ledger's Conway rules over the
 *     Head UTxO set using the Hydra-adjusted `LedgerEnv` from slice 10
 *     (`newLedgerEnv` + zeroed fees); only the Head UTxO carries between txs;
 *   - after cardano-ledger passes, Hydra rejects outputs that reuse a `TxIn`
 *     name already in the UTxO set and outputs not representable on chain
 *     (Byron addresses), then returns `withoutTxInputs tx utxo <> produced`;
 *   - phase-2 script evaluation is slice 12 (`src/ledger/scripts.ts`); phase-1
 *     still enforces witness presence / signatures / native scripts and the
 *     collateral-presence rules that trigger when Plutus scripts run.
 *
 * API: `applyTx(slot, utxo, tx, env) -> { utxo, error? }` where `utxo` is the
 * resulting Head UTxO (on rejection the input UTxO is returned unchanged,
 * i.e. an empty delta, as hydra-node returns `Left (tx, ValidationError)`), and
 * `error` is the typed primary failure (`rule` / `class` / `message` /
 * `details`) plus the full `failures` list of that stage.
 *
 * Every application emits one machine-readable event line (shape
 * `event=apply_tx tx=<txId> slot=<n> inputs=<n> outputs=<n> ok=<bool> rule=<code>`)
 * so runtime runs are observable without dumping structures.
 *
 * Golden-vector note: `conformance/vectors/ledger.json` (slice 03) is
 * inputs-only (upstream ledger tests are property-based and need a Haskell
 * dumper, which this host lacks). Its 5 Conway tx CBOR samples are decoded
 * with `decodeLedgerTx`; their body hash equals the golden `txId`, and applied
 * to the empty UTxO (no resolved inputs) they all reject with the
 * `unknown_input` class and leave the UTxO delta empty. Slice 13 appends
 * result-vector goldens.
 */
import {
  ConwayTx,
  ConwayTxBody,
  ConwayTxWitnessSet,
  type ConwayTxOut,
  type ConwayUTxO,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  Cbor,
  CborArray,
  CborBytes,
  CborMap,
  CborSimple,
  CborTag,
  CborUInt,
  type CborObj,
} from "@harmoniclabs/cbor";
import type { HydraLedgerEnv } from "./params";
import {
  applyTxError,
  ruleFailure,
  type ApplyTxError,
  type ApplyTxFailure,
} from "./rules/errors";
import { isByronAddress } from "./rules/credentials";
import {
  collectInputKeys,
  checkBalanceStage,
  checkCollateralStage,
  checkDisjointRefInputsStage,
  checkFeeStage,
  checkInputStage,
  checkOutputStage,
  checkRefScriptSizeStage,
  checkTxSizeStage,
  checkValidityStage,
  hydraPostLedgerChecks,
  utxoRefKey,
} from "./rules/utxo";
import { analyzeWitnesses } from "./rules/witnesses";
import { protocolMajorOf } from "./rules/params";
import {
  evaluateTxScripts,
  type Phase2Evaluation,
  type Phase2Failure,
} from "./scripts";

/** ApplyTxRule extension carried by phase-2 failures (slice 12); existing slice-11 codes stay the source for phase-1. */
export type Phase2ApplyRule =
  | "script_failed"
  | "validation_tag_mismatch"
  | "exunits_steps_exceeded"
  | "exunits_mem_exceeded"
  | "script_context_error"
  | "missing_datum"
  | "missing_script"
  | "malformed_script"
  | "missing_cost_model"
  | "redeemer_pointer_invalid";

/** A Head UTxO set keyed canonically as `<txIdHex>#<index>`. */
export type LedgerUTxO = ReadonlyMap<string, ConwayTxOut>;

/** Accepted UTxO input shapes: canonical map, record, or resolved Conway UTxO list. */
export type UtxoInput =
  | LedgerUTxO
  | Readonly<Record<string, ConwayTxOut>>
  | ReadonlyArray<ConwayUTxO>;

/** Transaction accepted by `applyTx`: a ledger-ts `ConwayTx` or a decoded `LedgerTx`. */
export interface LedgerTx {
  readonly body: ConwayTxBody;
  readonly witnesses: ConwayTxWitnessSet;
  readonly isScriptValid: boolean;
  readonly auxiliaryData?: unknown;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly txId: string;
}

export type ApplyTxTx = ConwayTx | LedgerTx;

export interface ApplyTxResult {
  /** The resulting UTxO set (input set unchanged on rejection). */
  readonly utxo: Map<string, ConwayTxOut>;
  readonly error?: ApplyTxError;
}

export type ApplyTxSlot = number | bigint;

/** Normalise any supported UTxO input shape to the canonical map. */
export function normalizeUtxo(input: UtxoInput): Map<string, ConwayTxOut> {
  const out = new Map<string, ConwayTxOut>();
  if (input instanceof Map) {
    for (const [key, value] of input) out.set(utxoRefKey(key), value);
    return out;
  }
  if (Array.isArray(input)) {
    for (const entry of input as ReadonlyArray<{ utxoRef: unknown; resolved: ConwayTxOut }>) {
      out.set(utxoRefKey(entry.utxoRef), entry.resolved);
    }
    return out;
  }
  const record = input as Readonly<Record<string, ConwayTxOut>>;
  for (const [key, value] of Object.entries(record)) out.set(utxoRefKey(key), value);
  return out;
}

/** Lift a ledger-ts `ConwayTx` (or an already decoded tx) into the rule view. */
export function asLedgerTx(tx: ApplyTxTx): LedgerTx {
  const maybeDecoded = tx as { txBytes?: unknown; txSize?: unknown };
  if (maybeDecoded.txBytes instanceof Uint8Array && typeof maybeDecoded.txSize === "number") {
    return tx as LedgerTx;
  }
  const conway = tx as ConwayTx;
  const bytes = conway.toCborBytes();
  return {
    body: conway.body,
    witnesses: conway.witnesses,
    isScriptValid: conway.isScriptValid,
    auxiliaryData: conway.auxiliaryData,
    txBytes: bytes,
    txSize: bytes.length,
    txId: conway.body.hash.toString(),
  };
}

function bytesOf(input: string | Uint8Array): Uint8Array {
  if (input instanceof Uint8Array) return input;
  const hex = input.trim().replace(/^0x/, "");
  if (hex.length % 2 !== 0) throw new Error(`odd-length tx hex (${hex.length} chars)`);
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

/**
 * Normalise witness-set bootstrap witnesses for ledger-ts decoding.
 *
 * The frozen Conway tx corpus carries `bootstrapWitnesses` with a chain code
 * that is not 32 bytes (3 or 0 bytes in upstream `ReasonablySized (Tx ConwayEra)`
 * generated samples); cardano-ledger accepts and hashes the bytes as given but
 * ledger-ts `BootstrapWitness.fromCborObj` enforces a 32-byte `Hash32`. Pad the
 * chain code to 32 for the decoded view (the original bytes stay in `txBytes`
 * for size rules; bootstrap signature checking is not exercised in phase-1).
 */
function normalizeWitnessMap(map: CborMap): CborMap {
  const entries = map.map.map((entry) => {
    if (!(entry.k instanceof CborUInt) || Number(entry.k.num) !== 2) return entry;
    if (!(entry.v instanceof CborTag)) return entry;
    const data = entry.v.data;
    if (!(data instanceof CborArray)) return entry;
    const items = data.array.map((item) => {
      if (!(item instanceof CborArray) || item.array.length !== 4) return item;
      const chain = item.array[2];
      if (!(chain instanceof CborBytes) || chain.bytes.length === 32) return item;
      const padded = new Uint8Array(32);
      padded.set(chain.bytes.slice(0, 32));
      const parts = item.array.slice();
      parts[2] = new CborBytes(padded);
      return new CborArray(parts);
    });
    return { k: entry.k, v: new CborTag(entry.v.tag, new CborArray(items)) } as { k: CborObj; v: CborObj };
  });
  return new CborMap(entries, { indefinite: map.indefinite });
}

/**
 * Decode a Conway transaction from CBOR/hex (lenient bootstrap witness chain
 * codes), preserving the original bytes for size measurements.
 */
export function decodeLedgerTx(input: string | Uint8Array): LedgerTx {
  const bytes = bytesOf(input);
  const parsed = Cbor.parse(Uint8Array.from(bytes), { keepRef: true });
  if (!(parsed instanceof CborArray) || parsed.array.length !== 4) {
    throw new Error("Conway tx CBOR must be a 4-element array [body, witnesses, isValid, auxData]");
  }
  const [bodyObj, witnessObj, validObj] = parsed.array;
  if (bodyObj === undefined || !(witnessObj instanceof CborMap)) {
    throw new Error("Conway tx CBOR: missing body/witness set");
  }
  const body = ConwayTxBody.fromCborObj(bodyObj);
  const witnesses = ConwayTxWitnessSet.fromCborObj(normalizeWitnessMap(witnessObj));
  const isScriptValid = !(validObj instanceof CborSimple && validObj.simple === false);
  const auxiliaryData = parsed.array[3];
  return {
    body,
    witnesses,
    isScriptValid,
    ...(auxiliaryData instanceof CborSimple && (auxiliaryData.simple === null || auxiliaryData.simple === undefined)
      ? {}
      : { auxiliaryData }),
    txBytes: Uint8Array.from(bytes),
    txSize: bytes.length,
    txId: body.hash.toString(),
  };
}

function emitApplyTxEvent(
  txId: string,
  slot: bigint,
  body: ConwayTxBody,
  ok: boolean,
  rule: string,
): void {
  console.log(
    `event=apply_tx tx=${txId} slot=${slot.toString()} inputs=${body.inputs.length} outputs=${body.outputs.length} ok=${ok} rule=${rule}`,
  );
}

function emitPhase2Event(txId: string, slot: bigint, evaluation: Phase2Evaluation): void {
  const rules = evaluation.failures.length === 0 ? "none" : evaluation.failures.map((f) => f.rule).join(",");
  console.log(
    `event=phase2_eval tx=${txId} slot=${slot.toString()} redeemers=${evaluation.redeemers.length} scripts_ok=${evaluation.ok} used_steps=${evaluation.totalUsed.steps.toString()} used_mem=${evaluation.totalUsed.mem.toString()} rule=${rules}`,
  );
}

function asApplyTxFailure(failure: Phase2Failure): ApplyTxFailure {
  return {
    rule: failure.rule as unknown as ApplyTxFailure["rule"],
    class: failure.class as unknown as ApplyTxFailure["class"],
    message: failure.message,
    ...(failure.details === undefined ? {} : { details: failure.details }),
  };
}

/** Hydra post-ledger checks for a phase-2-invalid tx (only collateral return is produced). */
function hydraPhase2InvalidPostChecks(
  body: ConwayTxBody,
  utxo: ReadonlyMap<string, ConwayTxOut>,
  txId: string,
): ApplyTxFailure[] {
  const collReturn = body.collateralReturn;
  if (collReturn === undefined) return [];
  const failures: ApplyTxFailure[] = [];
  const name = `${txId}#${body.outputs.length}`;
  if (utxo.has(name)) {
    failures.push(
      ruleFailure("reused_output_name", `transaction produces outputs under names already in the UTxO set: [${name}]`, {
        reused: [name],
      }),
    );
  }
  if (isByronAddress(collReturn.address)) {
    failures.push(
      ruleFailure("unrepresentable_output", "transaction creates an output that cannot be represented on chain", {
        byronOutputs: 1,
      }),
    );
  }
  return failures;
}

function protocolParamsOf(env: HydraLedgerEnv): ProtocolParameters {
  return env.ledgerPp;
}

/**
 * Apply one L2 transaction to the Head UTxO (phase-1).
 *
 * @param slot chain slot used for validity bounds (Hydra `ChainSlot`)
 * @param utxo the Head UTxO before this transaction
 * @param tx Conway transaction (`ConwayTx`) or decoded `LedgerTx`
 * @param env Hydra ledger env from slice 10 (`ledgerPp` is Hydra-adjusted)
 */
/** Optional phase-2 context parameters (Hydra L2 default: Conway, pparams pv, chain-slot clock). */
export interface ApplyTxOptions {
  /** Maps a chain slot to POSIX milliseconds for the script validity interval (`slot * 1000` by default). */
  readonly slotToPosixMs?: (slot: bigint) => bigint | null;
  readonly protocolVersion?: number;
  readonly era?: number;
}

export function applyTx(
  slot: ApplyTxSlot,
  utxoInput: UtxoInput,
  txInput: ApplyTxTx,
  env: HydraLedgerEnv,
  options: ApplyTxOptions = {},
): ApplyTxResult {
  const utxo = normalizeUtxo(utxoInput);
  const tx = asLedgerTx(txInput);
  const body = tx.body;
  const pp = protocolParamsOf(env);
  const slotNo = BigInt(slot);
  const keys = collectInputKeys(body);
  const txId = body.hash.toString();

  let failures: ApplyTxFailure[] = checkInputStage(body, utxo);
  let phase2Invalid = false;

  if (failures.length === 0) {
    const resolved = new Map<string, ConwayTxOut>();
    for (const key of keys.all) {
      const output = utxo.get(key);
      if (output !== undefined) resolved.set(key, output);
    }
    const analysis = analyzeWitnesses(body, resolved, tx.witnesses);

    failures = checkValidityStage(body, slotNo);
    if (failures.length === 0) failures = checkTxSizeStage(tx.txSize, pp);
    if (failures.length === 0) failures = checkOutputStage(body, pp);
    if (failures.length === 0) failures = checkBalanceStage(body, utxo, pp);
    if (failures.length === 0) {
      failures = checkFeeStage(body, tx.witnesses, tx.txSize, analysis.refScriptBytes, pp);
    }
    if (failures.length === 0) {
      failures = checkCollateralStage(body, utxo, analysis.runsPlutus, pp);
    }
    if (failures.length === 0) failures = checkDisjointRefInputsStage(body, pp);
    if (failures.length === 0) failures = checkRefScriptSizeStage(analysis.refScriptBytes);
    if (failures.length === 0) failures = [...analysis.failures];

    // Phase-2: evaluate Plutus scripts. A script failure either rejects
    // (isScriptValid = true -> ValidationTagMismatch) or makes the transaction
    // phase-2-invalid (isScriptValid = false -> collateral is consumed and its
    // change returned); budget overflow names the step/memory limit.
    if (failures.length === 0) {
      const p2tx = {
        body: tx.body,
        witnesses: tx.witnesses,
        isScriptValid: tx.isScriptValid,
        txBytes: tx.txBytes,
        txId,
      };
      const phase2 = evaluateTxScripts(p2tx, utxo, pp, {
        era: options.era ?? 7,
        protocolVersion: options.protocolVersion ?? protocolMajorOf(pp) ?? 11,
        slot: slotNo,
        ...(options.slotToPosixMs === undefined ? {} : { slotToPosixMs: options.slotToPosixMs }),
      });
      emitPhase2Event(txId, slotNo, phase2);
      if (phase2.collectFailure !== undefined) {
        failures = [asApplyTxFailure(phase2.collectFailure)];
      } else if (!phase2.ok) {
        const first = phase2.failures[0];
        const maxTxBudget = phase2.failures.some(
          (f) => (f.details as { scope?: string } | undefined)?.scope === "max_tx",
        );
        if (first === undefined) {
          failures = [asApplyTxFailure({
            rule: "script_failed",
            class: "script_failed",
            message: "Plutus validation failed: script evaluation error",
          })];
        } else if (maxTxBudget || tx.isScriptValid) {
          failures = phase2.failures.map(asApplyTxFailure);
        } else {
          phase2Invalid = true;
        }
      } else if (!tx.isScriptValid) {
        failures = [asApplyTxFailure({
          rule: "validation_tag_mismatch",
          class: "validation_tag_mismatch",
          message: "ValidationTagMismatch: PassedUnexpectedly (isScriptValid = false but every script succeeded)",
          details: { isScriptValid: false },
        })];
      }
      if (failures.length === 0) {
        failures = phase2Invalid
          ? hydraPhase2InvalidPostChecks(body, utxo, txId)
          : hydraPostLedgerChecks(body, utxo);
      }
    }
  }

  if (failures.length > 0) {
    const error = applyTxError(failures);
    emitApplyTxEvent(txId, slotNo, body, false, error.rule);
    return { utxo, error };
  }

  // Right: withoutTxInputs tx utxo <> produced.
  // Phase2Valid spends inputs and produces outputs; Phase2Invalid spends only
  // collateral inputs and produces only the collateral return (at index
  // outputs.length) — hydra-node Hydra.Ledger.Cardano.applyTx.
  const next = new Map(utxo);
  if (phase2Invalid) {
    for (const key of keys.collateral) next.delete(key);
    if (body.collateralReturn !== undefined) {
      next.set(`${txId}#${body.outputs.length}`, body.collateralReturn);
    }
  } else {
    for (const key of keys.spent) next.delete(key);
    for (let index = 0; index < body.outputs.length; index += 1) {
      const output = body.outputs[index];
      if (output !== undefined) next.set(`${txId}#${index}`, output);
    }
  }
  emitApplyTxEvent(txId, slotNo, body, true, "none");
  return { utxo: next };
}

export type { ApplyTxError, ApplyTxFailure } from "./rules/errors";
export type { ApplyTxRule } from "./rules/errors";
export { ruleFailure } from "./rules/errors";
