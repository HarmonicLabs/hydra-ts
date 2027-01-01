/**
 * Hydra-fees ledger-params adapter for applyTx phase-1 (slice 11).
 *
 * gerolamo's `evaluateTxRules` is mempool-phase and takes a flat `TxRuleParams`
 * shape; this adapter reads the same quantities from the Hydra-adjusted
 * `ProtocolParameters` already produced by slice 10 (`src/ledger/params.ts`).
 * Under the frozen Hydra golden params every fee input is zero
 * (`txFeePerByte`, `txFeeFixed`, `executionUnitPrices`, `utxoCostPerByte`,
 * `minfeeRefScriptCostPerByte`), so `minFee` is 0 and no fee is charged.
 */
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";

export interface RationalParts {
  readonly num: bigint;
  readonly den: bigint;
}

export interface MinFeeResult {
  readonly total: bigint;
  readonly sizeFee: bigint;
  readonly scriptFee: bigint;
  readonly refScriptFee: bigint;
}

const ZERO: RationalParts = { num: 0n, den: 1n };

/** Read a ledger integer (number | bigint | numeric string) as bigint. */
export function integerOf(value: unknown): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") return BigInt(Math.trunc(value));
  if (typeof value === "string") return BigInt(value);
  return 0n;
}

/** Read a `Rational` field: CborPositiveRational, `[num, den]`, or number. */
export function rationalParts(value: unknown): RationalParts {
  if (value === null || value === undefined) return ZERO;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value === 0) return ZERO;
    if (Number.isInteger(value)) return { num: BigInt(value), den: 1n };
    // decimal string expansion, reduced below when multiplied
    const text = value.toString();
    const m = /^(\d+)(?:\.(\d+))?$/.exec(text);
    if (m === null) return ZERO;
    const intPart = m[1] ?? "0";
    const frac = m[2] ?? "";
    const num = BigInt(intPart + frac);
    const den = 10n ** BigInt(frac.length);
    const g = gcd(num, den);
    return { num: num / g, den: den / g };
  }
  if (Array.isArray(value)) {
    const num = integerOf(value[0]);
    const den = integerOf(value[1]);
    return den === 0n ? ZERO : { num, den };
  }
  const obj = value as { num?: unknown; den?: unknown };
  if (obj.num !== undefined && obj.den !== undefined) {
    const den = integerOf(obj.den);
    return den === 0n ? ZERO : { num: integerOf(obj.num), den };
  }
  return ZERO;
}

function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x === 0n ? 1n : x;
}

function ceilDiv(num: bigint, den: bigint): bigint {
  if (den <= 0n) return 0n;
  if (num <= 0n) return 0n;
  return (num + den - 1n) / den;
}

function executionPrices(pp: ProtocolParameters): { mem: RationalParts; step: RationalParts } {
  const raw = pp.executionUnitPrices as unknown;
  if (Array.isArray(raw)) {
    return { mem: rationalParts(raw[0]), step: rationalParts(raw[1]) };
  }
  if (raw !== null && typeof raw === "object") {
    const obj = raw as { priceMemory?: unknown; priceSteps?: unknown };
    return { mem: rationalParts(obj.priceMemory), step: rationalParts(obj.priceSteps) };
  }
  return { mem: ZERO, step: ZERO };
}

/** Alonzo+ `txscriptfee` for total ex units against exact rational prices. */
export function scriptExecutionFee(
  mem: bigint,
  steps: bigint,
  priceMem: RationalParts,
  priceStep: RationalParts,
): bigint {
  if (mem <= 0n && steps <= 0n) return 0n;
  const num = mem * priceMem.num * priceStep.den + steps * priceStep.num * priceMem.den;
  const den = priceMem.den * priceStep.den;
  return ceilDiv(num, den);
}

/** Conway `tierRefScriptFee`: stride 25,600 bytes, price growth 6/5, floored. */
export function tierRefScriptFee(
  totalBytes: number,
  base: RationalParts,
  stride = 25_600,
  multiplier: RationalParts = { num: 6n, den: 5n },
): bigint {
  if (totalBytes <= 0 || base.num === 0n) return 0n;
  let accNum = 0n;
  let accDen = 1n;
  let pNum = base.num;
  let pDen = base.den;
  let n = BigInt(totalBytes);
  const inc = BigInt(stride);
  while (n >= inc) {
    accNum = accNum * pDen + inc * pNum * accDen;
    accDen *= pDen;
    pNum *= multiplier.num;
    pDen *= multiplier.den;
    n -= inc;
    const g = gcd(accNum, accDen);
    accNum /= g;
    accDen /= g;
  }
  accNum = accNum * pDen + n * pNum * accDen;
  accDen *= pDen;
  return accNum / accDen;
}

/** `getMinFeeTxUtxo`: size fee + ex-unit fee + reference-script fee. */
export function minFeeForTx(
  pp: ProtocolParameters,
  txSize: number,
  exUnits: { mem: bigint; steps: bigint },
  refScriptBytes: number,
): MinFeeResult {
  const feePerByte = integerOf(pp.txFeePerByte);
  const feeFixed = integerOf(pp.txFeeFixed);
  const sizeFee = feePerByte * BigInt(txSize) + feeFixed;
  const prices = executionPrices(pp);
  const scriptFee = scriptExecutionFee(exUnits.mem, exUnits.steps, prices.mem, prices.step);
  const refBase = rationalParts(pp.minfeeRefScriptCostPerByte);
  const refScriptFee = tierRefScriptFee(refScriptBytes, refBase);
  return { total: sizeFee + scriptFee + refScriptFee, sizeFee, scriptFee, refScriptFee };
}

/** `collateralPercentage` of fee, ceil (`CollateralTooSmall` requirement). */
export function collateralRequiredLovelace(fee: bigint, collateralPercentage: bigint): bigint {
  if (fee <= 0n || collateralPercentage <= 0n) return 0n;
  const scaled = fee * collateralPercentage;
  return (scaled + 99n) / 100n;
}

/** Protocol major version if the params carry one (Conway golden: 11). */
export function protocolMajorOf(pp: ProtocolParameters): number | null {
  const pv = pp.protocolVersion;
  if (pv === null || pv === undefined) return null;
  return Number(pv.major);
}

export interface DepositParams {
  readonly keyDeposit: bigint;
  readonly poolDeposit: bigint;
  readonly drepDeposit: bigint;
}

export function depositParamsOf(pp: ProtocolParameters): DepositParams {
  return {
    keyDeposit: integerOf(pp.stakeAddressDeposit),
    poolDeposit: integerOf(pp.stakePoolDeposit),
    drepDeposit: integerOf(pp.drepDeposit),
  };
}
