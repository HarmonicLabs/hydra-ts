/**
 * Hydra L2 ledger parameters + ledger environment (slice 10).
 *
 * Ports the Hydra-specific parameter handling around
 * `Hydra.Ledger.Cardano.newLedgerEnv` (hydra-node 2.5.0, pinned at
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525) and the
 * FIXED upstream conversion that hydra-node's own harness applies before it
 * hands a protocol-parameters file to the node
 * (`hydra-cluster/src/HydraNode.hs` `preparePParams`, plus the zeroed-fee
 * `defaultPParams` fixture in `Test.Hydra.Tx.Fixture`).
 *
 * # Hydra deltas (why these fields are zeroed)
 *
 * Hydra is a fee-less ledger: `PParams` keeps the Conway shape for
 * `applyTxWithFullValidation`, but the fee / price fields are zeroed so
 * `minFee` contributes 0 and L2 transactions move value exactly:
 *
 *   - txFeeFixed            = 0     (no fixed per-tx fee)
 *   - txFeePerByte          = 0     (no per-byte fee)
 *   - executionUnitPrices   = [0,0] (no per-memory / per-step price)
 *   - utxoCostPerByte       = 0     (no coins-per-UTxO-byte cost on L2)
 *   - treasuryCut           = 0     (no treasury cut from fees; fees are 0)
 *   - minFeeRefScriptCostPerByte = 0 (no reference-script fee)
 *
 * Deposits / stake are EXCLUDED from L2 handling: Hydra applies Conway tx
 * rules to the Head's UTxO set only (no certificates, no reward accounts, no
 * epoch accounting). `newLedgerEnv` leaves `ledgerEpochNo = Nothing` and an
 * empty `ledgerAccount` (treasury 0, reserves 0); the stake/pool/governance
 * parameter fields are still mapped so the `ProtocolParameters` object is a
 * complete cardano-ledger-ts `PParams` and the CBOR/Data views match.
 *
 * All of `stakeAddressDeposit`, `stakePoolDeposit`, `poolRetireMaxEpoch`,
 * `stakePoolTargetNum`, `poolPledgeInfluence`, `monetaryExpansion`,
 * `minPoolCost`, the collateral / governance / voting fields keep their JSON
 * values; only the seven fee fields above are overwritten by
 * `applyHydraLedgerAdjustments`.
 *
 * # Golden vectors
 *
 * The mapped field names and units are locked against the golden vector in
 * `src/ledger/params.test.ts` (`HYDRA_INPUT_PARAMS` + `GOLDEN_HYDRA_LEDGER_PARAMS`):
 * the JSON field values come from hydra-node's own
 * `hydra-cluster/config/protocol-parameters.json` (the file `preparePParams`
 * writes for `hydra-node --ledger-protocol-parameters`), converted with the
 * Hydra delta above. Its PlutusV3 cost model is byte-identical to the
 * vendored `contracts/genesis/protocol-parameters-dijkstra.json`
 * (`plutusV3CostModel`, 297 entries) which is asserted by the test.
 *
 * # Parameter-name mapping (JSON -> cardano-ledger-ts ProtocolParameters)
 *
 * Cardano JSON (Conway/Dijkstra era) uses ledger field names except for a few
 * aliases, and legacy cardano-cli style snake_case names are also accepted
 * (cardano-l2 skill table):
 *
 *   - min_fee_a -> txFeePerByte          - coins_per_utxo_size -> utxoCostPerByte
 *   - min_fee_b -> txFeeFixed            - max_tx_ex_mem/steps -> maxTxExecutionUnits
 *   - price_mem/step -> executionUnitPrices (memory, steps)
 *   - PlutusV1/V2/V3 -> PlutusScriptV1/V2/V3 (cost models)
 *   - committeeMinSize -> minCommitteSize (ledger-ts spelling)
 *   - committeeMaxTermLength -> committeeTermLimit
 *   - govActionLifetime -> governanceActionValidityPeriod
 *     govActionDeposit -> governanceActionDeposit
 *     dRepDeposit -> drepDeposit
 *     dRepActivity -> drepActivityPeriod
 *   - dRepVotingThresholds.updateToConstitution -> updateConstitution
 *   - poolVotingThresholds.ppSecurityGroup -> securityRelevantVotingThresholds
 *   - minFeeRefScriptCostPerByte -> minfeeRefScriptCostPerByte (ledger-ts spelling)
 *
 * Units: lovelace for Coin fields; exact rationals (`CborPositiveRational`
 * num/den, lowest terms) for the rational fields; `ExBudget` keeps JSON
 * `memory` -> `mem`, `steps` -> `cpu`; cost-model entries are signed int64
 * numbers (the V3 model legitimately contains negative values such as -900).
 */
import { CborPositiveRational } from "@harmoniclabs/cbor";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import type {
  PParamsDrepVotingThresholds,
  PParamsPoolVotingThresholds,
  ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { readFileSync } from "node:fs";

/** ledger-ts `CostModels` shape carried by `ProtocolParameters` (from cardano-costmodels-ts). */
type CostModels = ProtocolParameters["costModels"];

/** Errors thrown while parsing / mapping ledger protocol parameters. `field` is the JSON key (or dotted path). */
export class LedgerParamsError extends Error {
  readonly field: string;

  constructor(field: string, detail: string) {
    super(`protocol parameter "${field}": ${detail}`);
    this.name = "LedgerParamsError";
    this.field = field;
  }
}

type JsonRecord = Record<string, unknown>;

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const hasOwn = (obj: JsonRecord, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(obj, key);

// ---------------------------------------------------------------------------
// Field names / aliases (see header mapping table)
// ---------------------------------------------------------------------------

const FIELD_ALIASES = {
  txFeePerByte: ["txFeePerByte", "min_fee_a"],
  txFeeFixed: ["txFeeFixed", "min_fee_b"],
  maxBlockBodySize: ["maxBlockBodySize"],
  maxTxSize: ["maxTxSize"],
  maxBlockHeaderSize: ["maxBlockHeaderSize"],
  stakeAddressDeposit: ["stakeAddressDeposit", "key_deposit", "keyDeposit"],
  stakePoolDeposit: ["stakePoolDeposit", "pool_deposit", "poolDeposit"],
  poolRetireMaxEpoch: ["poolRetireMaxEpoch", "pool_retire_max_epoch"],
  stakePoolTargetNum: ["stakePoolTargetNum", "pool_target_num", "stake_pool_target_num"],
  poolPledgeInfluence: ["poolPledgeInfluence", "pool_pledge_influence"],
  monetaryExpansion: ["monetaryExpansion", "monetary_expansion"],
  treasuryCut: ["treasuryCut", "treasury_cut"],
  minPoolCost: ["minPoolCost", "min_pool_cost"],
  utxoCostPerByte: ["utxoCostPerByte", "coins_per_utxo_size", "coins_per_utxo_byte"],
  maxValueSize: ["maxValueSize", "max_value_size"],
  collateralPercentage: ["collateralPercentage", "collateral_percentage"],
  maxCollateralInputs: ["maxCollateralInputs", "max_collateral_inputs"],
  minCommitteSize: ["committeeMinSize", "minCommitteSize", "min_committee_size"],
  committeeTermLimit: ["committeeMaxTermLength", "committeeTermLimit", "committee_term_limit"],
  governanceActionValidityPeriod: [
    "govActionLifetime",
    "governanceActionValidityPeriod",
    "gov_action_lifetime",
  ],
  governanceActionDeposit: ["govActionDeposit", "governanceActionDeposit", "gov_action_deposit"],
  drepDeposit: ["dRepDeposit", "drepDeposit", "drep_deposit"],
  drepActivityPeriod: ["dRepActivity", "drepActivityPeriod", "drep_activity", "drep_activity_period"],
  minfeeRefScriptCostPerByte: [
    "minFeeRefScriptCostPerByte",
    "minfeeRefScriptCostPerByte",
    "min_fee_ref_script_cost_per_byte",
  ],
} as const;

interface FoundField {
  readonly name: string;
  readonly value: unknown;
}

function findField(raw: JsonRecord, aliases: readonly string[]): FoundField {
  for (const name of aliases) {
    if (hasOwn(raw, name) && raw[name] !== undefined) {
      return { name, value: raw[name] };
    }
  }
  const primary = aliases[0] ?? "<unknown>";
  const extra = aliases.length > 1 ? ` (accepted names: ${aliases.join(", ")})` : "";
  throw new LedgerParamsError(primary, `missing required field${extra}`);
}

function findFieldPrefixed(raw: JsonRecord, aliases: readonly string[], prefix: string): FoundField {
  for (const name of aliases) {
    if (hasOwn(raw, name) && raw[name] !== undefined) {
      return { name, value: raw[name] };
    }
  }
  const primary = aliases[0] ?? "<unknown>";
  const extra = aliases.length > 1 ? ` (accepted names: ${aliases.join(", ")})` : "";
  throw new LedgerParamsError(`${prefix}.${primary}`, `missing required field${extra}`);
}

// ---------------------------------------------------------------------------
// Primitive readers
// ---------------------------------------------------------------------------

function readUInt(value: unknown, field: string): number | bigint {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new LedgerParamsError(field, `expected a non-negative integer, got ${String(value)}`);
    }
    // cardano-ledger-ts `canBeUInteger` accepts numbers only up to 2^32-1
    // (its forceBigUInt uses `>>> 0`); keep larger values as bigint so the
    // mapped PParams validates and never truncates (e.g. govActionDeposit 1e11).
    return value > 0xffffffff ? BigInt(value) : value;
  }
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new LedgerParamsError(field, `expected a non-negative integer, got ${String(value)}`);
    }
    return value;
  }
  throw new LedgerParamsError(field, `expected a non-negative integer, got ${describe(value)}`);
}

function readInteger(value: unknown, field: string): number | bigint {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new LedgerParamsError(field, `expected an integer, got ${String(value)}`);
    }
    return value;
  }
  if (typeof value === "bigint") return value;
  throw new LedgerParamsError(field, `expected an integer, got ${describe(value)}`);
}

function describe(value: unknown): string {
  if (value === null) return "null";
  if (value === undefined) return "undefined";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return Object.prototype.toString.call(value);
    }
  }
  return String(value);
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

/**
 * Exact non-negative rational from a JSON decimal number/string (or an object
 * `{ numerator, denominator }`), reduced to lowest terms so the CBOR
 * `#6.30([num, den])` matches Haskell `boundRational`.
 */
function readRational(value: unknown, field: string): CborPositiveRational {
  let num: bigint;
  let den: bigint;

  if (isRecord(value) && hasOwn(value, "numerator") && hasOwn(value, "denominator")) {
    const numerator = readRationalInteger(value["numerator"] as unknown, `${field}.numerator`);
    const denominator = readRationalInteger(value["denominator"] as unknown, `${field}.denominator`);
    num = numerator;
    den = denominator;
    if (den <= 0n) {
      throw new LedgerParamsError(`${field}.denominator`, `expected a positive denominator, got ${String(den)}`);
    }
  } else if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0) {
      throw new LedgerParamsError(field, `expected a non-negative rational, got ${String(value)}`);
    }
    const parsed = parseDecimalRational(value.toString(), field);
    num = parsed.num;
    den = parsed.den;
  } else if (typeof value === "string") {
    const parsed = parseDecimalRational(value, field);
    num = parsed.num;
    den = parsed.den;
  } else {
    throw new LedgerParamsError(field, `expected a non-negative rational, got ${describe(value)}`);
  }

  if (num < 0n) {
    throw new LedgerParamsError(field, `expected a non-negative rational, got -${String(-num)}/${String(den)}`);
  }
  const g = gcd(num, den);
  return new CborPositiveRational(num / g, den / g);
}

function readRationalInteger(value: unknown, field: string): bigint {
  if (typeof value === "number" && Number.isSafeInteger(value)) return BigInt(value);
  if (typeof value === "bigint") return value;
  throw new LedgerParamsError(field, `expected an integer, got ${describe(value)}`);
}

function parseDecimalRational(text: string, field: string): { num: bigint; den: bigint } {
  const trimmed = text.trim();
  const match = /^([+-]?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(trimmed);
  if (match === null) {
    throw new LedgerParamsError(field, `expected a non-negative decimal rational, got ${JSON.stringify(text)}`);
  }
  const sign = match[1] === "-" ? -1n : 1n;
  const intPart = match[2] ?? "0";
  const fracPart = match[3] ?? "";
  const exponent = match[4] === undefined ? 0 : Number(match[4]);
  if (!Number.isInteger(exponent) || Math.abs(exponent) > 100) {
    throw new LedgerParamsError(field, `rational exponent out of range in ${JSON.stringify(text)}`);
  }
  let num = sign * BigInt(intPart + fracPart);
  let den = 1n;
  const scale = exponent - fracPart.length;
  if (scale > 0) num *= 10n ** BigInt(scale);
  else if (scale < 0) den = 10n ** BigInt(-scale);
  return { num, den };
}

// ---------------------------------------------------------------------------
// Field mappers
// ---------------------------------------------------------------------------

function mapExBudget(raw: JsonRecord, prefix: string): ExBudget {
  const memoryField = findFieldPrefixed(raw, ["memory", "mem", "max_mem"], prefix);
  const stepsField = findFieldPrefixed(raw, ["steps", "cpu", "max_steps"], prefix);
  const memory = readUInt(memoryField.value, `${prefix}.${memoryField.name}`);
  const steps = readUInt(stepsField.value, `${prefix}.${stepsField.name}`);
  return new ExBudget({ mem: BigInt(memory), cpu: BigInt(steps) });
}

function mapExecutionUnits(raw: JsonRecord, field: string): ExBudget {
  if (hasOwn(raw, field) && raw[field] !== undefined) {
    const value = raw[field];
    if (!isRecord(value)) {
      throw new LedgerParamsError(field, `expected an object with memory and steps, got ${describe(value)}`);
    }
    return mapExBudget(value, field);
  }
  const legacyAliases: Record<string, [string, string]> = {
    maxTxExecutionUnits: ["max_tx_ex_mem", "max_tx_ex_steps"],
    maxBlockExecutionUnits: ["max_block_ex_mem", "max_block_ex_steps"],
  };
  const pair = legacyAliases[field];
  if (pair !== undefined && hasOwn(raw, pair[0]) && hasOwn(raw, pair[1])) {
    const memory = readUInt(raw[pair[0]], pair[0]);
    const steps = readUInt(raw[pair[1]], pair[1]);
    return new ExBudget({ mem: BigInt(memory), cpu: BigInt(steps) });
  }
  throw new LedgerParamsError(
    field,
    pair !== undefined
      ? `missing required field (or legacy pair ${pair.join("/")})`
      : "missing required field",
  );
}

function mapExecutionUnitPrices(raw: JsonRecord): [CborPositiveRational, CborPositiveRational] {
  if (hasOwn(raw, "executionUnitPrices") && raw["executionUnitPrices"] !== undefined) {
    const value = raw["executionUnitPrices"];
    if (Array.isArray(value) && value.length === 2) {
      return [
        readRational(value[0], "executionUnitPrices[0]"),
        readRational(value[1], "executionUnitPrices[1]"),
      ];
    }
    if (!isRecord(value)) {
      throw new LedgerParamsError(
        "executionUnitPrices",
        `expected an object with priceMemory and priceSteps, got ${describe(value)}`,
      );
    }
    const memoryField = findFieldPrefixed(value, ["priceMemory", "price_mem"], "executionUnitPrices");
    const stepsField = findFieldPrefixed(value, ["priceSteps", "price_step"], "executionUnitPrices");
    return [
      readRational(memoryField.value, `executionUnitPrices.${memoryField.name}`),
      readRational(stepsField.value, `executionUnitPrices.${stepsField.name}`),
    ];
  }
  // Legacy cardano-cli form: top-level price_mem / price_step.
  if (hasOwn(raw, "price_mem") || hasOwn(raw, "price_step")) {
    const memory = findField(raw, ["price_mem"]).value;
    const steps = findField(raw, ["price_step"]).value;
    return [readRational(memory, "price_mem"), readRational(steps, "price_step")];
  }
  throw new LedgerParamsError("executionUnitPrices", "missing required field (or price_mem/price_step)");
}

function mapCostModelValue(value: unknown, path: string, minLength: number): number[] | Record<string, number> {
  if (Array.isArray(value)) {
    if (value.length < minLength) {
      throw new LedgerParamsError(
        path,
        `expected at least ${minLength} cost-model entries, got ${value.length}`,
      );
    }
    return value.map((entry, index) => {
      const parsed = readInteger(entry, `${path}[${index}]`);
      return typeof parsed === "bigint" ? Number(parsed) : parsed;
    });
  }
  if (isRecord(value)) {
    const mapped: Record<string, number> = {};
    for (const key of Object.keys(value)) {
      const parsed = readInteger(value[key], `${path}.${key}`);
      mapped[key] = typeof parsed === "bigint" ? Number(parsed) : parsed;
    }
    return mapped;
  }
  throw new LedgerParamsError(path, `expected an integer array or named cost-model object, got ${describe(value)}`);
}

function mapCostModels(value: unknown, path = "costModels"): CostModels {
  if (!isRecord(value)) {
    throw new LedgerParamsError(path, `expected an object, got ${describe(value)}`);
  }
  const out: Record<string, unknown> = {};
  const definitions: readonly [string, string, number][] = [
    ["PlutusV1", "PlutusScriptV1", 166],
    ["PlutusV2", "PlutusScriptV2", 175],
    ["PlutusV3", "PlutusScriptV3", 251],
  ];
  for (const [inputKey, outputKey, minLength] of definitions) {
    let rawModel: unknown;
    let rawName = inputKey;
    if (hasOwn(value, inputKey) && value[inputKey] !== undefined) {
      rawModel = value[inputKey];
    } else if (hasOwn(value, outputKey) && value[outputKey] !== undefined) {
      rawModel = value[outputKey];
      rawName = outputKey;
    } else {
      continue;
    }
    out[outputKey] = mapCostModelValue(rawModel, `${path}.${rawName}`, minLength);
  }

  // Dijkstra-era Plutus V4 cost model (language id 3). The cardano-ledger-ts
  // Conway CostModels carries it in unknownLanguages["3"] (same CBOR key 3 as
  // DijkstraProtocolParameters.PlutusScriptV4).
  let plutusV4: unknown;
  let plutusV4Name = "PlutusV4";
  if (hasOwn(value, "PlutusV4") && value["PlutusV4"] !== undefined) {
    plutusV4 = value["PlutusV4"];
  } else if (hasOwn(value, "PlutusScriptV4") && value["PlutusScriptV4"] !== undefined) {
    plutusV4 = value["PlutusScriptV4"];
    plutusV4Name = "PlutusScriptV4";
  }

  let unknownLanguages: Record<string, unknown> = {};
  if (hasOwn(value, "unknownLanguages") && value["unknownLanguages"] !== undefined) {
    const rawUnknown = value["unknownLanguages"];
    if (!isRecord(rawUnknown)) {
      throw new LedgerParamsError(`${path}.unknownLanguages`, `expected an object, got ${describe(rawUnknown)}`);
    }
    for (const key of Object.keys(rawUnknown)) {
      const lang = Number(key);
      if (!Number.isInteger(lang) || lang < 3 || lang > 255) {
        throw new LedgerParamsError(`${path}.unknownLanguages.${key}`, "language id must be an integer 3..255");
      }
      const entries = rawUnknown[key];
      if (!Array.isArray(entries)) {
        throw new LedgerParamsError(
          `${path}.unknownLanguages.${key}`,
          `expected an integer array, got ${describe(entries)}`,
        );
      }
      unknownLanguages[key] = entries.map((entry, index) =>
        Number(readInteger(entry, `${path}.unknownLanguages.${key}[${index}]`)),
      );
    }
  }
  if (plutusV4 !== undefined) {
    unknownLanguages["3"] = mapCostModelValue(plutusV4, `${path}.${plutusV4Name}`, 1);
  }
  if (Object.keys(unknownLanguages).length > 0) out["unknownLanguages"] = unknownLanguages;

  if (!hasOwn(out, "PlutusScriptV1") && !hasOwn(out, "PlutusScriptV2") && !hasOwn(out, "PlutusScriptV3") && Object.keys(unknownLanguages).length === 0) {
    throw new LedgerParamsError(path, "expected at least one of PlutusV1, PlutusV2, PlutusV3 or PlutusV4");
  }
  // The array/named shapes satisfy cardano-costmodels-ts at runtime; the
  // declared interface has literal-length tuple types tightened by TS.
  return out as unknown as CostModels;
}

function mapPoolVotingThresholds(value: unknown, path: string): PParamsPoolVotingThresholds {
  if (!isRecord(value)) {
    throw new LedgerParamsError(path, `expected an object, got ${describe(value)}`);
  }
  const motionNoConfidence = findFieldPrefixed(value, ["motionNoConfidence"], path);
  const committeeNormal = findFieldPrefixed(value, ["committeeNormal"], path);
  const committeeNoConfidence = findFieldPrefixed(value, ["committeeNoConfidence"], path);
  const hardForkInitiation = findFieldPrefixed(value, ["hardForkInitiation"], path);
  const security = findFieldPrefixed(
    value,
    ["ppSecurityGroup", "securityRelevantVotingThresholds", "security_relevant_voting_thresholds"],
    path,
  );
  return {
    motionNoConfidence: readRational(motionNoConfidence.value, `${path}.${motionNoConfidence.name}`),
    committeeNormal: readRational(committeeNormal.value, `${path}.${committeeNormal.name}`),
    committeeNoConfidence: readRational(committeeNoConfidence.value, `${path}.${committeeNoConfidence.name}`),
    hardForkInitiation: readRational(hardForkInitiation.value, `${path}.${hardForkInitiation.name}`),
    securityRelevantVotingThresholds: readRational(security.value, `${path}.${security.name}`),
  };
}

function mapDrepVotingThresholds(value: unknown, path: string): PParamsDrepVotingThresholds {
  if (!isRecord(value)) {
    throw new LedgerParamsError(path, `expected an object, got ${describe(value)}`);
  }
  const read = (rawNames: readonly string[]): CborPositiveRational => {
    const found = findFieldPrefixed(value, rawNames, path);
    return readRational(found.value, `${path}.${found.name}`);
  };
  return {
    motionNoConfidence: read(["motionNoConfidence"]),
    committeeNormal: read(["committeeNormal"]),
    committeeNoConfidence: read(["committeeNoConfidence"]),
    updateConstitution: read(["updateToConstitution", "updateConstitution"]),
    hardForkInitiation: read(["hardForkInitiation"]),
    ppNetworkGroup: read(["ppNetworkGroup"]),
    ppEconomicGroup: read(["ppEconomicGroup"]),
    ppTechnicalGroup: read(["ppTechnicalGroup"]),
    ppGovGroup: read(["ppGovGroup"]),
    treasuryWithdrawal: read(["treasuryWithdrawal"]),
  };
}

function mapProtocolVersion(value: unknown): { major: number; minor: number } {
  if (!isRecord(value)) {
    throw new LedgerParamsError("protocolVersion", `expected an object with major and minor, got ${describe(value)}`);
  }
  const majorField = findFieldPrefixed(value, ["major"], "protocolVersion");
  const minorField = findFieldPrefixed(value, ["minor"], "protocolVersion");
  const major = readUInt(majorField.value, `protocolVersion.${majorField.name}`);
  const minor = readUInt(minorField.value, `protocolVersion.${minorField.name}`);
  return { major: Number(major), minor: Number(minor) };
}

// ---------------------------------------------------------------------------
// Public mapping / environment API
// ---------------------------------------------------------------------------

/**
 * Map one parsed protocol-parameters JSON value (Conway / Dijkstra era) to the
 * cardano-ledger-ts `ProtocolParameters` fields, WITHOUT the Hydra zero-fee
 * delta (use `applyHydraLedgerAdjustments` or `parseHydraProtocolParametersJson`
 * for the Hydra ledger parameters).
 */
export function mapProtocolParametersJson(raw: unknown): ProtocolParameters {
  if (!isRecord(raw)) {
    throw new LedgerParamsError("$", `expected a JSON object, got ${describe(raw)}`);
  }
  const required = (aliases: readonly string[]): { name: string; value: unknown } => findField(raw, aliases);
  const uint = (aliases: readonly string[]): number | bigint => {
    const found = required(aliases);
    return readUInt(found.value, found.name);
  };
  const rational = (aliases: readonly string[]): CborPositiveRational => {
    const found = required(aliases);
    return readRational(found.value, found.name);
  };

  const protocolVersion = hasOwn(raw, "protocolVersion") && raw["protocolVersion"] !== undefined
    ? { protocolVersion: mapProtocolVersion(raw["protocolVersion"]) }
    : {};

  const mapped: ProtocolParameters = {
    txFeePerByte: uint(FIELD_ALIASES.txFeePerByte),
    txFeeFixed: uint(FIELD_ALIASES.txFeeFixed),
    maxBlockBodySize: uint(FIELD_ALIASES.maxBlockBodySize),
    maxTxSize: uint(FIELD_ALIASES.maxTxSize),
    maxBlockHeaderSize: uint(FIELD_ALIASES.maxBlockHeaderSize),
    stakeAddressDeposit: uint(FIELD_ALIASES.stakeAddressDeposit),
    stakePoolDeposit: uint(FIELD_ALIASES.stakePoolDeposit),
    poolRetireMaxEpoch: uint(FIELD_ALIASES.poolRetireMaxEpoch),
    stakePoolTargetNum: uint(FIELD_ALIASES.stakePoolTargetNum),
    poolPledgeInfluence: rational(FIELD_ALIASES.poolPledgeInfluence),
    monetaryExpansion: rational(FIELD_ALIASES.monetaryExpansion),
    treasuryCut: rational(FIELD_ALIASES.treasuryCut),
    ...protocolVersion,
    minPoolCost: uint(FIELD_ALIASES.minPoolCost),
    utxoCostPerByte: uint(FIELD_ALIASES.utxoCostPerByte),
    costModels: mapCostModels(required(["costModels"]).value),
    executionUnitPrices: mapExecutionUnitPrices(raw),
    maxTxExecutionUnits: mapExecutionUnits(raw, "maxTxExecutionUnits"),
    maxBlockExecutionUnits: mapExecutionUnits(raw, "maxBlockExecutionUnits"),
    maxValueSize: uint(FIELD_ALIASES.maxValueSize),
    collateralPercentage: uint(FIELD_ALIASES.collateralPercentage),
    maxCollateralInputs: uint(FIELD_ALIASES.maxCollateralInputs),
    poolVotingThresholds: mapPoolVotingThresholds(
      required(["poolVotingThresholds"]).value,
      "poolVotingThresholds",
    ),
    drepVotingThresholds: mapDrepVotingThresholds(
      required(["drepVotingThresholds", "dRepVotingThresholds"]).value,
      "drepVotingThresholds",
    ),
    minCommitteSize: uint(FIELD_ALIASES.minCommitteSize),
    committeeTermLimit: uint(FIELD_ALIASES.committeeTermLimit),
    governanceActionValidityPeriod: uint(FIELD_ALIASES.governanceActionValidityPeriod),
    governanceActionDeposit: uint(FIELD_ALIASES.governanceActionDeposit),
    drepDeposit: uint(FIELD_ALIASES.drepDeposit),
    drepActivityPeriod: uint(FIELD_ALIASES.drepActivityPeriod),
    minfeeRefScriptCostPerByte: rational(FIELD_ALIASES.minfeeRefScriptCostPerByte),
  };
  return mapped;
}

/** Zero one rational as `CborPositiveRational(0, 1)`. */
function zeroRational(): CborPositiveRational {
  return new CborPositiveRational(0, 1);
}

/**
 * Apply the Hydra ledger deltas to an already-mapped `ProtocolParameters`
 * (fees / prices / UTxO byte cost / treasury cut / ref-script cost -> 0, see
 * the header and the golden vector in `src/ledger/params.test.ts`).
 * `newLedgerEnv` itself only sets the LedgerEnv fields; the zeroing is the
 * hydra-cluster `preparePParams` conversion (its `hydra-node` devnet params
 * file and the zero-fee `defaultPParams` fixture agree on fee = price = 0).
 */
export function applyHydraLedgerAdjustments(protocolParams: ProtocolParameters): ProtocolParameters {
  return {
    ...protocolParams,
    txFeePerByte: 0,
    txFeeFixed: 0,
    utxoCostPerByte: 0,
    treasuryCut: zeroRational(),
    executionUnitPrices: [zeroRational(), zeroRational()],
    minfeeRefScriptCostPerByte: zeroRational(),
  };
}

/** Parse JSON text and produce the adjusted Hydra L2 `ProtocolParameters`. */
export function parseHydraProtocolParametersJson(
  jsonText: string,
  options: { adjust?: boolean } = {},
): ProtocolParameters {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText) as unknown;
  } catch (error) {
    throw new LedgerParamsError("$json", `malformed JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const mapped = mapProtocolParametersJson(parsed);
  return options.adjust === false ? mapped : applyHydraLedgerAdjustments(mapped);
}

/** Read a JSON file and produce the adjusted Hydra L2 `ProtocolParameters`. */
export function loadHydraProtocolParametersFile(
  path: string,
  options: { adjust?: boolean } = {},
): ProtocolParameters {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new LedgerParamsError("$file", `cannot read ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
  return parseHydraProtocolParametersJson(text, options);
}

/**
 * Hydra ledger environment: the `Hydra.Ledger.Cardano.newLedgerEnv` fields.
 *
 *   ledgerSlotNo  = 0        (SlotNo 0; per-transaction slot is filled by applyTx)
 *   ledgerIx      = 0        (minBound; Hydra does not use the mempool ix)
 *   ledgerAccount = empty    (ChainAccountState mempty mempty -> treasury 0, reserves 0)
 *   ledgerPp      = protocolParams (the Hydra-adjusted PParams)
 *   ledgerEpochNo = Nothing  (null; no epoch-level rules on L2)
 */
export interface HydraLedgerEnv {
  readonly ledgerSlotNo: number;
  readonly ledgerIx: number;
  readonly ledgerAccount: { readonly treasury: bigint; readonly reserves: bigint };
  readonly ledgerPp: ProtocolParameters;
  readonly ledgerEpochNo: null;
}

export const HYDRA_LEDGER_ENV_DEFAULTS = {
  ledgerSlotNo: 0,
  ledgerIx: 0,
  ledgerAccount: { treasury: 0n, reserves: 0n },
  ledgerEpochNo: null,
} as const;

/** Build the Hydra ledger environment from Hydra-adjusted `ProtocolParameters`. */
export function newHydraLedgerEnv(protocolParams: ProtocolParameters): HydraLedgerEnv {
  return {
    ledgerSlotNo: HYDRA_LEDGER_ENV_DEFAULTS.ledgerSlotNo,
    ledgerIx: HYDRA_LEDGER_ENV_DEFAULTS.ledgerIx,
    ledgerAccount: HYDRA_LEDGER_ENV_DEFAULTS.ledgerAccount,
    ledgerPp: protocolParams,
    ledgerEpochNo: HYDRA_LEDGER_ENV_DEFAULTS.ledgerEpochNo,
  };
}

/** Load a Hydra protocol-parameters file and build its `newLedgerEnv`. */
export function loadHydraLedgerEnvFile(
  path: string,
  options: { adjust?: boolean } = {},
): HydraLedgerEnv {
  return newHydraLedgerEnv(loadHydraProtocolParametersFile(path, options));
}

/**
 * Parse hydra-tx's `genesis/protocol-parameters-dijkstra.json` form:
 * `{ "plutusV3CostModel": [297 signed integers] }` (optionally V1/V2
 * `plutusV1CostModel` / `plutusV2CostModel`). Maps to the ledger-ts
 * `CostModels` keys `PlutusScriptV1/V2/V3` with the same values, so the
 * vendored vector is the golden for the L2 Plutus V3 cost model.
 */
export function parseHydraCostModelGenesis(raw: unknown): CostModels {
  if (!isRecord(raw)) {
    throw new LedgerParamsError("$", `expected a JSON object, got ${describe(raw)}`);
  }
  const out: Record<string, unknown> = {};
  const specs: readonly [string, string, number][] = [
    ["plutusV1CostModel", "PlutusScriptV1", 166],
    ["plutusV2CostModel", "PlutusScriptV2", 175],
    ["plutusV3CostModel", "PlutusScriptV3", 251],
  ];
  let found = false;
  for (const [inputKey, outputKey, minLength] of specs) {
    if (!hasOwn(raw, inputKey) || raw[inputKey] === undefined) continue;
    const value = raw[inputKey];
    if (!Array.isArray(value)) {
      throw new LedgerParamsError(inputKey, `expected an integer array, got ${describe(value)}`);
    }
    if (value.length < minLength) {
      throw new LedgerParamsError(inputKey, `expected at least ${minLength} cost-model entries, got ${value.length}`);
    }
    out[outputKey] = value.map((entry, index) => {
      const parsed = readInteger(entry, `${inputKey}[${index}]`);
      return typeof parsed === "bigint" ? Number(parsed) : parsed;
    });
    found = true;
  }
  if (!found) {
    throw new LedgerParamsError("plutusV3CostModel", "missing required cost-model array");
  }
  return out as unknown as CostModels;
}

/** Read hydra-tx's genesis cost-model JSON file (vendored protocol-parameters-dijkstra.json). */
export function loadHydraCostModelGenesisFile(path: string): CostModels {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new LedgerParamsError("$file", `cannot read ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    throw new LedgerParamsError("$json", `malformed JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  return parseHydraCostModelGenesis(parsed);
}
