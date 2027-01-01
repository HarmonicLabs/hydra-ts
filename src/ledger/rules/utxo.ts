/**
 * UTxO/UTXOW predicate rules for L2 applyTx phase-1 (slice 11).
 *
 * Semantics follow cardano-ledger Conway UTXO/UTXOW as reused by gerolamo
 * (`consensus/rules/txRules.ts` + `ledgerChecks.ts`): inputs (spent, collateral,
 * reference) resolved against the Head UTxO, value conservation, Babbage
 * min-UTxO (`coinsPerUTxOByte * (160 + size)`), serialized value size limit,
 * validity interval bounds (`start <= slot < ttl`), tx size, minimum fee (zero
 * under Hydra params), collateral presence/percentage when Plutus scripts run,
 * and Conway reference-script size limit.
 *
 * Hydra-specific post-ledger checks come from `Hydra.Ledger.Cardano.applyTx`
 * (hydra-node 2.5.0): an output may not reuse a `TxIn` name already in the set,
 * and every output must be representable on chain (no Byron outputs).
 */
import type { ConwayTxBody, ConwayTxOut, ConwayTxWitnessSet, ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { ruleFailure, type ApplyTxFailure } from "./errors";
import { hashHex, isByronAddress, paymentCredentialOf } from "./credentials";
import {
  addAll,
  addUnit,
  diffUnits,
  minUtxoForOutput,
  negativeUnits,
  serializedValueSize,
  unitsEqual,
  unitsOf,
  type UnitMap,
} from "./value";
import {
  collateralRequiredLovelace,
  depositParamsOf,
  integerOf,
  minFeeForTx,
  protocolMajorOf,
} from "./params";

/** Max `txNonDistinctRefScriptsSize` per Conway tx (`ConwayTxRefScriptsSizeTooBig`). */
export const MAX_REF_SCRIPT_SIZE_PER_TX = 200 * 1024;

/** Canonical UTxO map key: `<txIdHex>#<index>`. */
export function utxoRefKey(ref: unknown): string {
  if (typeof ref === "string") {
    const text = ref.trim();
    const hashIndex = text.lastIndexOf("#");
    if (hashIndex < 0) return text.toLowerCase();
    const id = text.slice(0, hashIndex).toLowerCase();
    const index = Number.parseInt(text.slice(hashIndex + 1), 10);
    return `${id}#${Number.isFinite(index) ? index : 0}`;
  }
  const obj = ref as { id?: unknown; index?: unknown; utxoRef?: unknown };
  if (obj.utxoRef !== undefined) return utxoRefKey(obj.utxoRef);
  const id = hashHex(obj.id);
  const index = integerOf(obj.index);
  return `${id}#${index.toString()}`;
}

export interface InputKeys {
  readonly spent: string[];
  readonly collateral: string[];
  readonly reference: string[];
  readonly all: string[];
}

export function collectInputKeys(body: ConwayTxBody): InputKeys {
  const spent = body.inputs.map((input) => utxoRefKey(input.utxoRef));
  const collateral = (body.collateralInputs ?? []).map((input) => utxoRefKey(input.utxoRef));
  const reference = (body.refInputs ?? []).map((input) => utxoRefKey(input.utxoRef));
  const all = [...spent, ...collateral, ...reference];
  return { spent, collateral, reference, all };
}

/** Stage A: all spent/collateral/reference inputs exist; spent set non-empty. */
export function checkInputStage(body: ConwayTxBody, utxo: ReadonlyMap<string, ConwayTxOut>): ApplyTxFailure[] {
  const keys = collectInputKeys(body);
  const missingAll = keys.all.filter((key) => !utxo.has(key));
  if (missingAll.length > 0) {
    const uniqueMissing = [...new Set(missingAll)];
    const spentMissing = keys.spent.filter((key) => !utxo.has(key));
    const collateralMissing = keys.collateral.filter((key) => !utxo.has(key));
    const referenceMissing = keys.reference.filter((key) => !utxo.has(key));
    return [
      ruleFailure(
        "unknown_input",
        `BadInputsUTxO: spends ${uniqueMissing.length} input(s) not in the UTxO set: ${uniqueMissing.slice(0, 3).join(", ")}`,
        {
          missing: uniqueMissing,
          missingCount: uniqueMissing.length,
          spentMissing,
          collateralMissing,
          referenceMissing,
        },
      ),
    ];
  }
  if (keys.spent.length === 0) {
    return [
      ruleFailure("empty_inputs", "EmptyInputSet: transaction spends no inputs", { spentInputs: 0 }),
    ];
  }
  return [];
}

/** Stage B: Allegra+ validity interval, `validityIntervalStart <= slot < ttl`. */
export function checkValidityStage(body: ConwayTxBody, slot: bigint): ApplyTxFailure[] {
  const failures: ApplyTxFailure[] = [];
  if (body.ttl !== undefined) {
    const ttl = BigInt(body.ttl);
    if (slot >= ttl) {
      failures.push(ruleFailure(
        "validity_expired",
        `OutsideValidityIntervalUTxO: expired: ttl ${ttl} ≤ slot ${slot}`,
        { ttl: ttl.toString(), slot: slot.toString() },
      ));
    }
  }
  if (body.validityIntervalStart !== undefined) {
    const start = BigInt(body.validityIntervalStart);
    if (slot < start) {
      failures.push(ruleFailure(
        "validity_not_yet_valid",
        `OutsideValidityIntervalUTxO: not yet valid: start ${start} > slot ${slot}`,
        { start: start.toString(), slot: slot.toString() },
      ));
    }
  }
  return failures;
}

export function checkTxSizeStage(txSize: number, pp: ProtocolParameters): ApplyTxFailure[] {
  const max = integerOf(pp.maxTxSize);
  if (max > 0n && BigInt(txSize) > max) {
    return [
      ruleFailure(
        "tx_too_big",
        `MaxTxSizeUTxO: tx size ${txSize} > max ${max}`,
        { txSize, maxTxSize: max.toString() },
      ),
    ];
  }
  return [];
}

interface SizedOutput {
  readonly label: string;
  readonly out: ConwayTxOut;
}

function sizedOutputsOf(body: ConwayTxBody): SizedOutput[] {
  const outs: SizedOutput[] = body.outputs.map((out, index) => ({ label: `output ${index}`, out }));
  if (body.collateralReturn !== undefined) {
    outs.push({ label: "collateral return", out: body.collateralReturn });
  }
  return outs;
}

/** Stage D (outputs): no negative quantities, min-UTxO, max value size. */
export function checkOutputStage(body: ConwayTxBody, pp: ProtocolParameters): ApplyTxFailure[] {
  const failures: ApplyTxFailure[] = [];
  const coinsPerUtxoByte = integerOf(pp.utxoCostPerByte);
  const maxValSize = integerOf(pp.maxValueSize);

  for (const { label, out } of sizedOutputsOf(body)) {
    const units = unitsOf(out.value);
    for (const { unit, quantity } of negativeUnits(units)) {
      failures.push(ruleFailure(
        "negative_output",
        `NegativeOutput: ${label} has negative quantity ${quantity} for ${unit.slice(0, 16)}`,
        { label, unit, quantity: quantity.toString() },
      ));
    }
    if (coinsPerUtxoByte > 0n) {
      const lovelace = units.get("lovelace") ?? 0n;
      const min = minUtxoForOutput(out, coinsPerUtxoByte);
      if (lovelace < min) {
        failures.push(ruleFailure(
          "min_utxo_violation",
          `BabbageOutputTooSmallUTxO: ${label} below min UTxO: ${lovelace} < ${min}`,
          { label, lovelace: lovelace.toString(), min: min.toString() },
        ));
      }
    }
    if (maxValSize > 0n) {
      const size = serializedValueSize(units);
      if (BigInt(size) > maxValSize) {
        failures.push(ruleFailure(
          "output_too_big",
          `OutputTooBigUTxO: ${label} value is ${size} B > maxValSize ${maxValSize}`,
          { label, valueSize: size, maxValSize: maxValSize.toString() },
        ));
      }
    }
  }
  return failures;
}

// ---------------------------------------------------------------------------
// Certificate deposits / refunds in the fee-less L2 balance
// ---------------------------------------------------------------------------

interface CertLike {
  certType?: unknown;
  stakeCredential?: { hash?: unknown } | unknown;
  poolParams?: { operator?: unknown };
  coin?: unknown;
  deposit?: unknown;
}

function certCredId(cred: unknown): string | null {
  if (cred === null || cred === undefined) return null;
  const direct = cred as { hash?: unknown };
  const h = hashHex(direct.hash ?? cred);
  return h === "" ? null : h;
}

function certDepositsAndRefunds(
  certs: readonly CertLike[],
  deposits: ReturnType<typeof depositParamsOf>,
): { deposits: bigint; refunds: bigint } {
  let depositTotal = 0n;
  let refundTotal = 0n;
  const newPools = new Set<string>();
  const registeredInTx = new Set<string>();
  for (const cert of certs) {
    const t = Number(cert.certType);
    const cred = certCredId(cert.stakeCredential);
    switch (t) {
      case 0:
      case 7:
      case 11:
      case 12:
      case 13:
        depositTotal += deposits.keyDeposit;
        if (cred !== null) registeredInTx.add(cred);
        break;
      case 1:
      case 8:
        if (cred !== null && registeredInTx.has(cred)) {
          registeredInTx.delete(cred);
          refundTotal += deposits.keyDeposit;
          break;
        }
        if (t === 8) refundTotal += integerOf(cert.deposit ?? cert.coin ?? deposits.keyDeposit);
        else refundTotal += deposits.keyDeposit;
        break;
      case 3: {
        const operator = hashHex(cert.poolParams?.operator);
        if (operator !== "" && !newPools.has(operator)) {
          newPools.add(operator);
          depositTotal += deposits.poolDeposit;
        } else if (operator === "") {
          depositTotal += deposits.poolDeposit;
        }
        break;
      }
      case 16:
        depositTotal += deposits.drepDeposit;
        break;
      case 17:
        refundTotal += integerOf(cert.coin ?? cert.deposit ?? 0);
        break;
      default:
        break;
    }
  }
  return { deposits: depositTotal, refunds: refundTotal };
}

/** Stage E: value preservation (consumed == produced, fee-less Hydra params). */
export function checkBalanceStage(
  body: ConwayTxBody,
  utxo: ReadonlyMap<string, ConwayTxOut>,
  pp: ProtocolParameters,
): ApplyTxFailure[] {
  const consumed: UnitMap = new Map();
  for (const input of body.inputs) {
    const output = utxo.get(utxoRefKey(input.utxoRef));
    if (output === undefined) return [];
    addAll(consumed, unitsOf(output.value));
  }
  if (body.mint !== undefined) addAll(consumed, unitsOf(body.mint));
  for (const withdrawal of body.withdrawals?.map ?? []) {
    const amount = integerOf((withdrawal as unknown as { amount?: unknown }).amount);
    if (amount !== 0n) addUnit(consumed, "lovelace", amount);
  }
  const certs = (body.certs ?? []) as unknown as CertLike[];
  const certFlows = certDepositsAndRefunds(certs, depositParamsOf(pp));
  if (certFlows.refunds !== 0n) addUnit(consumed, "lovelace", certFlows.refunds);

  const produced: UnitMap = new Map();
  for (const output of body.outputs) addAll(produced, unitsOf(output.value));
  const fee = BigInt(body.fee);
  if (fee !== 0n) addUnit(produced, "lovelace", fee);
  if (body.donation !== undefined) {
    const donation = BigInt(body.donation);
    if (donation !== 0n) addUnit(produced, "lovelace", donation);
  }
  for (const proposal of body.proposalProcedures ?? []) {
    const deposit = integerOf((proposal as unknown as { deposit?: unknown }).deposit);
    if (deposit !== 0n) addUnit(produced, "lovelace", deposit);
  }
  if (certFlows.deposits !== 0n) addUnit(produced, "lovelace", certFlows.deposits);

  if (!unitsEqual(consumed, produced)) {
    return [
      ruleFailure("unbalanced_value", `value not conserved: ${diffUnits(consumed, produced)}`, {
        consumed: [...consumed].map(([unit, q]) => `${unit}=${q}`),
        produced: [...produced].map(([unit, q]) => `${unit}=${q}`),
      }),
    ];
  }
  return [];
}

function redeemerExUnits(
  redeemers: readonly unknown[] | undefined,
): { mem: bigint; steps: bigint } {
  let mem = 0n;
  let steps = 0n;
  const byPurpose = new Map<string, { mem: bigint; steps: bigint }>();
  for (const raw of redeemers ?? []) {
    const r = raw as { tag?: unknown; index?: unknown; execUnits?: { mem?: unknown; cpu?: unknown; steps?: unknown } };
    const units = r.execUnits;
    const entry = {
      mem: integerOf(units?.mem),
      steps: units?.steps !== undefined ? integerOf(units.steps) : integerOf(units?.cpu),
    };
    byPurpose.set(`${Number(r.tag ?? 0)}:${Number(r.index ?? 0)}`, entry);
  }
  for (const entry of byPurpose.values()) {
    mem += entry.mem;
    steps += entry.steps;
  }
  return { mem, steps };
}

/** Stage F: `fee >= minFee` (min fee is 0 under the Hydra golden params). */
export function checkFeeStage(
  body: ConwayTxBody,
  witnesses: ConwayTxWitnessSet,
  txSize: number,
  refScriptBytes: number,
  pp: ProtocolParameters,
): ApplyTxFailure[] {
  const exUnits = redeemerExUnits(witnesses.redeemers as readonly unknown[] | undefined);
  const minFee = minFeeForTx(pp, txSize, exUnits, refScriptBytes);
  const fee = BigInt(body.fee);
  if (fee < minFee.total) {
    return [
      ruleFailure(
        "fee_below_min",
        `FeeTooSmallUTxO: fee ${fee} below minimum ${minFee.total} (size ${txSize})`,
        {
          fee: fee.toString(),
          minFee: minFee.total.toString(),
          sizeFee: minFee.sizeFee.toString(),
          scriptFee: minFee.scriptFee.toString(),
          refScriptFee: minFee.refScriptFee.toString(),
        },
      ),
    ];
  }
  return [];
}

/** Stage G: collateral presence and rules, only when Plutus scripts run. */
export function checkCollateralStage(
  body: ConwayTxBody,
  utxo: ReadonlyMap<string, ConwayTxOut>,
  runsPlutus: boolean,
  pp: ProtocolParameters,
): ApplyTxFailure[] {
  if (!runsPlutus) return [];
  const failures: ApplyTxFailure[] = [];
  const collateral = body.collateralInputs ?? [];
  const maxCollateral = integerOf(pp.maxCollateralInputs);
  if (collateral.length === 0) {
    failures.push(ruleFailure("missing_collateral", "Plutus scripts without collateral inputs"));
  }
  if (maxCollateral > 0n && BigInt(collateral.length) > maxCollateral) {
    failures.push(ruleFailure(
      "too_many_collateral_inputs",
      `BabbageTooManyCollateralInputs: ${collateral.length} collateral inputs > max ${maxCollateral}`,
      { count: collateral.length, max: maxCollateral.toString() },
    ));
  }

  const total: UnitMap = new Map();
  for (const input of collateral) {
    const key = utxoRefKey(input.utxoRef);
    const output = utxo.get(key);
    if (output === undefined) continue;
    const cred = paymentCredentialOf(output.address);
    if (cred?.kind === "script") {
      failures.push(ruleFailure(
        "bad_collateral",
        `BadCollateralUTxO: collateral input ${key} is a script address`,
        { input: key },
      ));
    }
    addAll(total, unitsOf(output.value));
  }

  const collReturn = body.collateralReturn;
  const net: UnitMap = new Map(total);
  if (collReturn !== undefined) {
    addAll(net, unitsOf(collReturn.value), -1n);
  }
  for (const [unit, quantity] of net) {
    if (unit !== "lovelace" && quantity !== 0n) {
      failures.push(ruleFailure(
        "bad_collateral",
        `collateral carries non-ADA assets (${unit.slice(0, 12)}…) without a matching return`,
        { unit, quantity: quantity.toString() },
      ));
    }
  }
  const netAda = net.get("lovelace") ?? 0n;
  const fee = BigInt(body.fee);
  const required = collateralRequiredLovelace(fee, integerOf(pp.collateralPercentage));
  if (collateral.length > 0 && netAda < required) {
    failures.push(ruleFailure(
      "collateral_too_small",
      `collateral ${netAda} < required ${required} (fee ${fee} × ${integerOf(pp.collateralPercentage)}%)`,
      { netAda: netAda.toString(), required: required.toString() },
    ));
  }
  const totalCollateral = body.totCollateral;
  if (totalCollateral !== undefined && totalCollateral !== netAda) {
    failures.push(ruleFailure(
      "bad_total_collateral",
      `IncorrectTotalCollateralField: total_collateral ${totalCollateral} ≠ collateral − return ${netAda}`,
      { totalCollateral: totalCollateral.toString(), netAda: netAda.toString() },
    ));
  } else if (collReturn !== undefined && totalCollateral === undefined) {
    failures.push(ruleFailure(
      "bad_total_collateral",
      `IncorrectTotalCollateralField: collateral return present without total_collateral (expected ${netAda})`,
      { netAda: netAda.toString() },
    ));
  }
  return failures;
}

/** Babbage reference inputs must be disjoint from spent inputs (protocol 9-10). */
export function checkDisjointRefInputsStage(
  body: ConwayTxBody,
  pp: ProtocolParameters,
): ApplyTxFailure[] {
  const refs = body.refInputs ?? [];
  if (refs.length === 0) return [];
  const pv = protocolMajorOf(pp);
  if (pv === null || pv < 9 || pv > 10) return [];
  const spent = new Set(body.inputs.map((input) => utxoRefKey(input.utxoRef)));
  const common = refs
    .map((input) => utxoRefKey(input.utxoRef))
    .filter((key) => spent.has(key));
  if (common.length === 0) return [];
  return [
    ruleFailure(
      "nondisjoint_ref_inputs",
      `BabbageNonDisjointRefInputs: ${common.length} input(s) also referenced: ${common.slice(0, 2).join(", ")}`,
      { common, count: common.length },
    ),
  ];
}

/** Conway `ConwayTxRefScriptsSizeTooBig` over `inputs ∪ refInputs` scripts. */
export function checkRefScriptSizeStage(refScriptBytes: number): ApplyTxFailure[] {
  if (refScriptBytes > MAX_REF_SCRIPT_SIZE_PER_TX) {
    return [
      ruleFailure(
        "reference_script_too_big",
        `ConwayTxRefScriptsSizeTooBig: ${refScriptBytes} B > max ${MAX_REF_SCRIPT_SIZE_PER_TX}`,
        { refScriptBytes, max: MAX_REF_SCRIPT_SIZE_PER_TX },
      ),
    ];
  }
  return [];
}

/**
 * Hydra.Ledger.Cardano.applyTx post-ledger checks, run only after the ledger
 * rules pass (so a transaction failing there keeps the ledger's reason):
 *  - outputs must not reuse a `TxIn` name already in the UTxO set;
 *  - every produced output must be representable on chain (not a Byron output).
 */
export function hydraPostLedgerChecks(
  body: ConwayTxBody,
  originalUtxo: ReadonlyMap<string, ConwayTxOut>,
): ApplyTxFailure[] {
  const txId = body.hash.toString();
  const reused: string[] = [];
  for (let index = 0; index < body.outputs.length; index += 1) {
    const key = `${txId}#${index}`;
    if (originalUtxo.has(key)) reused.push(key);
  }
  if (reused.length > 0) {
    return [
      ruleFailure(
        "reused_output_name",
        `transaction produces outputs under names already in the UTxO set: [${reused.join(", ")}]`,
        { reused },
      ),
    ];
  }
  const byronInputs = body.outputs.filter((out) => isByronAddress(out.address));
  if (byronInputs.length > 0) {
    return [
      ruleFailure(
        "unrepresentable_output",
        "transaction creates an output that cannot be represented on chain",
        { byronOutputs: byronInputs.length },
      ),
    ];
  }
  return [];
}
