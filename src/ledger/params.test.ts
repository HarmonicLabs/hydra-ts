/**
 * Hydra L2 ledger parameters tests (slice 10).
 *
 * Golden vector provenance:
 *  - Field names/units/values: hydra-node's own conversion of L1 protocol
 *    parameters into the fee-less Hydra L2 params, i.e.
 *    `hydra-cluster/src/HydraNode.hs` `preparePParams` (zero txFeeFixed,
 *    txFeePerByte, executionUnitPrices, utxoCostPerByte, treasuryCut,
 *    minFeeRefScriptCostPerByte) applied to the
 *    `hydra-cluster/config/protocol-parameters.json` values at pinned
 *    cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525
 *    (hydra-node 2.5.0). `Test.Hydra.Tx.Fixture.defaultPParams` also zeroes
 *    fees/prices.
 *  - Plutus V3 cost model: the vendored
 *    `contracts/genesis/protocol-parameters-dijkstra.json`
 *    (`plutusV3CostModel`, 297 signed entries) which is byte-identical to the
 *    PlutusV3 model in hydra-cluster/config/protocol-parameters.json.
 *  - LedgerEnv: `Hydra.Ledger.Cardano.newLedgerEnv` (slot 0, ix minBound = 0,
 *    empty treasury/reserves account, epochNo Nothing).
 */
import { expect, test } from "bun:test";
import { CborPositiveRational } from "@harmoniclabs/cbor";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import { isProtocolParameters, type ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  applyHydraLedgerAdjustments,
  LedgerParamsError,
  loadHydraCostModelGenesisFile,
  loadHydraLedgerEnvFile,
  loadHydraProtocolParametersFile,
  mapProtocolParametersJson,
  newHydraLedgerEnv,
  parseHydraProtocolParametersJson,
} from "./params";

const REPO_ROOT = join(import.meta.dir, "..", "..");
const VENDORED_GENESIS_PATH = join(REPO_ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json");

interface CostModelGenesis {
  plutusV3CostModel: number[];
}

const VENDORED_GENESIS = JSON.parse(readFileSync(VENDORED_GENESIS_PATH, "utf8")) as CostModelGenesis;
const VENDORED_V3_COST_MODEL = VENDORED_GENESIS.plutusV3CostModel;

/**
 * Input params in the Conway/Dijkstra cardano-cli JSON shape, populated with
 * the hydra-cluster/config/protocol-parameters.json values (the only full
 * protocol-parameters file hydra-node's cluster ships; its PlutusV3 model is
 * the vendored one). Only the V3 cost model is attached here; V1/V2 key
 * renaming is covered separately below.
 */
const HYDRA_INPUT_PARAMS = {
  txFeeFixed: 0,
  txFeePerByte: 0,
  utxoCostPerByte: 4310,
  executionUnitPrices: {
    priceMemory: 0,
    priceSteps: 0,
  },
  collateralPercentage: 150,
  committeeMaxTermLength: 365,
  committeeMinSize: 0,
  costModels: {
    PlutusV3: VENDORED_V3_COST_MODEL,
  },
  dRepActivity: 20,
  dRepDeposit: 500000000,
  dRepVotingThresholds: {
    committeeNoConfidence: 0.6,
    committeeNormal: 0.67,
    hardForkInitiation: 0.6,
    motionNoConfidence: 0.67,
    ppEconomicGroup: 0.67,
    ppGovGroup: 0.75,
    ppNetworkGroup: 0.67,
    ppTechnicalGroup: 0.67,
    treasuryWithdrawal: 0.67,
    updateToConstitution: 0.75,
  },
  govActionDeposit: 100000000000,
  govActionLifetime: 30,
  maxBlockBodySize: 90112,
  maxBlockExecutionUnits: {
    memory: 62000000,
    steps: 20000000000,
  },
  maxBlockHeaderSize: 1100,
  maxCollateralInputs: 3,
  maxTxExecutionUnits: {
    memory: 14000000,
    steps: 10000000000,
  },
  maxTxSize: 10250,
  maxValueSize: 5000,
  minFeeRefScriptCostPerByte: 0,
  minPoolCost: 170000000,
  monetaryExpansion: 3.0e-3,
  poolPledgeInfluence: 0.3,
  poolRetireMaxEpoch: 18,
  poolVotingThresholds: {
    committeeNoConfidence: 0.51,
    committeeNormal: 0.51,
    hardForkInitiation: 0.51,
    motionNoConfidence: 0.51,
    ppSecurityGroup: 0.51,
  },
  protocolVersion: {
    major: 11,
    minor: 0,
  },
  stakeAddressDeposit: 2000000,
  stakePoolDeposit: 500000000,
  stakePoolTargetNum: 500,
  treasuryCut: 0.2,
} as const;

/**
 * Golden mapped protocol parameters AFTER the Hydra zero-fee delta:
 * exact rationals are [numerator, denominator] strings (lowest terms),
 * execution budgets are { memory, steps } bigints rendered as numbers, and
 * the cost model is the vendored 297-entry PlutusV3 model.
 */
const GOLDEN_HYDRA_LEDGER_PARAMS = {
  txFeePerByte: 0,
  txFeeFixed: 0,
  maxBlockBodySize: 90112,
  maxTxSize: 10250,
  maxBlockHeaderSize: 1100,
  stakeAddressDeposit: 2000000,
  stakePoolDeposit: 500000000,
  poolRetireMaxEpoch: 18,
  stakePoolTargetNum: 500,
  poolPledgeInfluence: ["3", "10"],
  monetaryExpansion: ["3", "1000"],
  treasuryCut: ["0", "1"],
  protocolVersion: { major: 11, minor: 0 },
  minPoolCost: 170000000,
  utxoCostPerByte: 0,
  costModels: {
    PlutusScriptV3: VENDORED_V3_COST_MODEL,
  },
  executionUnitPrices: [
    ["0", "1"],
    ["0", "1"],
  ],
  maxTxExecutionUnits: { memory: 14000000, steps: 10000000000 },
  maxBlockExecutionUnits: { memory: 62000000, steps: 20000000000 },
  maxValueSize: 5000,
  collateralPercentage: 150,
  maxCollateralInputs: 3,
  poolVotingThresholds: {
    motionNoConfidence: ["51", "100"],
    committeeNormal: ["51", "100"],
    committeeNoConfidence: ["51", "100"],
    hardForkInitiation: ["51", "100"],
    securityRelevantVotingThresholds: ["51", "100"],
  },
  drepVotingThresholds: {
    motionNoConfidence: ["67", "100"],
    committeeNormal: ["67", "100"],
    committeeNoConfidence: ["3", "5"],
    updateConstitution: ["3", "4"],
    hardForkInitiation: ["3", "5"],
    ppNetworkGroup: ["67", "100"],
    ppEconomicGroup: ["67", "100"],
    ppTechnicalGroup: ["67", "100"],
    ppGovGroup: ["3", "4"],
    treasuryWithdrawal: ["67", "100"],
  },
  minCommitteSize: 0,
  committeeTermLimit: 365,
  governanceActionValidityPeriod: 30,
  governanceActionDeposit: 100000000000n,
  drepDeposit: 500000000,
  drepActivityPeriod: 20,
  minfeeRefScriptCostPerByte: ["0", "1"],
} as const;

const GOLDEN_KEYS = Object.keys(GOLDEN_HYDRA_LEDGER_PARAMS).sort();

function plainRational(value: unknown): [string, string] | number {
  if (value instanceof CborPositiveRational) {
    return [value.num.toString(), value.den.toString()];
  }
  if (typeof value === "number") return value;
  if (typeof value === "object" && value !== null && "num" in value && "den" in value) {
    const rational = value as { num: bigint | number; den: bigint | number };
    return [String(rational.num), String(rational.den)];
  }
  throw new Error(`not a rational: ${String(value)}`);
}

function plainExecutionUnits(value: unknown): { memory: number; steps: number } | unknown {
  if (value instanceof ExBudget) {
    return { memory: Number(value.mem), steps: Number(value.cpu) };
  }
  if (
    typeof value === "object" &&
    value !== null &&
    "mem" in value &&
    "cpu" in value
  ) {
    const budget = value as { mem: bigint | number; cpu: bigint | number };
    return { memory: Number(budget.mem), steps: Number(budget.cpu) };
  }
  return value;
}

/** Normalize a mapped ProtocolParameters into a plain comparable object. */
function plainProtocolParameters(params: ProtocolParameters): Record<string, unknown> {
  const prices = params.executionUnitPrices;
  const protocolVersion = params.protocolVersion;
  return {
    txFeePerByte: params.txFeePerByte,
    txFeeFixed: params.txFeeFixed,
    maxBlockBodySize: params.maxBlockBodySize,
    maxTxSize: params.maxTxSize,
    maxBlockHeaderSize: params.maxBlockHeaderSize,
    stakeAddressDeposit: params.stakeAddressDeposit,
    stakePoolDeposit: params.stakePoolDeposit,
    poolRetireMaxEpoch: params.poolRetireMaxEpoch,
    stakePoolTargetNum: params.stakePoolTargetNum,
    poolPledgeInfluence: plainRational(params.poolPledgeInfluence),
    monetaryExpansion: plainRational(params.monetaryExpansion),
    treasuryCut: plainRational(params.treasuryCut),
    protocolVersion:
      protocolVersion === undefined
        ? undefined
        : { major: Number(protocolVersion.major), minor: Number(protocolVersion.minor) },
    minPoolCost: params.minPoolCost,
    utxoCostPerByte: params.utxoCostPerByte,
    costModels: params.costModels,
    executionUnitPrices: Array.isArray(prices)
      ? [plainRational(prices[0]), plainRational(prices[1])]
      : {
          priceMemory: plainRational(prices.priceMemory),
          priceSteps: plainRational(prices.priceSteps),
        },
    maxTxExecutionUnits: plainExecutionUnits(params.maxTxExecutionUnits),
    maxBlockExecutionUnits: plainExecutionUnits(params.maxBlockExecutionUnits),
    maxValueSize: params.maxValueSize,
    collateralPercentage: params.collateralPercentage,
    maxCollateralInputs: params.maxCollateralInputs,
    poolVotingThresholds: {
      motionNoConfidence: plainRational(params.poolVotingThresholds.motionNoConfidence),
      committeeNormal: plainRational(params.poolVotingThresholds.committeeNormal),
      committeeNoConfidence: plainRational(params.poolVotingThresholds.committeeNoConfidence),
      hardForkInitiation: plainRational(params.poolVotingThresholds.hardForkInitiation),
      securityRelevantVotingThresholds: plainRational(
        params.poolVotingThresholds.securityRelevantVotingThresholds,
      ),
    },
    drepVotingThresholds: {
      motionNoConfidence: plainRational(params.drepVotingThresholds.motionNoConfidence),
      committeeNormal: plainRational(params.drepVotingThresholds.committeeNormal),
      committeeNoConfidence: plainRational(params.drepVotingThresholds.committeeNoConfidence),
      updateConstitution: plainRational(params.drepVotingThresholds.updateConstitution),
      hardForkInitiation: plainRational(params.drepVotingThresholds.hardForkInitiation),
      ppNetworkGroup: plainRational(params.drepVotingThresholds.ppNetworkGroup),
      ppEconomicGroup: plainRational(params.drepVotingThresholds.ppEconomicGroup),
      ppTechnicalGroup: plainRational(params.drepVotingThresholds.ppTechnicalGroup),
      ppGovGroup: plainRational(params.drepVotingThresholds.ppGovGroup),
      treasuryWithdrawal: plainRational(params.drepVotingThresholds.treasuryWithdrawal),
    },
    minCommitteSize: params.minCommitteSize,
    committeeTermLimit: params.committeeTermLimit,
    governanceActionValidityPeriod: params.governanceActionValidityPeriod,
    governanceActionDeposit: params.governanceActionDeposit,
    drepDeposit: params.drepDeposit,
    drepActivityPeriod: params.drepActivityPeriod,
    minfeeRefScriptCostPerByte: plainRational(params.minfeeRefScriptCostPerByte),
  };
}

function expectEveryFieldEqualsGolden(plain: Record<string, unknown>, golden: Record<string, unknown>) {
  expect(Object.keys(plain).sort()).toEqual(Object.keys(golden).sort());
  for (const [field, expected] of Object.entries(golden)) {
    expect({ field, value: plain[field] }).toEqual({ field, value: expected });
  }
}

// module-under-test imports are above with the fixture helpers; nothing else imported here

test("mapped Hydra ledger parameters equal every golden field (zero-fee delta + vendored V3 cost model)", () => {
  const parsed = parseHydraProtocolParametersJson(JSON.stringify(HYDRA_INPUT_PARAMS));
  expect(isProtocolParameters(parsed)).toBe(true);

  const plain = plainProtocolParameters(parsed);
  expectEveryFieldEqualsGolden(plain, GOLDEN_HYDRA_LEDGER_PARAMS as unknown as Record<string, unknown>);
  expect(Object.keys(plain).sort()).toEqual(GOLDEN_KEYS);
  console.log(
    `event=ledger_params_mapped fields=${Object.keys(plain).length} txFeePerByte=${parsed.txFeePerByte} txFeeFixed=${parsed.txFeeFixed} utxoCostPerByte=${parsed.utxoCostPerByte} treasuryCut=${String((parsed.treasuryCut as CborPositiveRational).num)}/${String((parsed.treasuryCut as CborPositiveRational).den)} v3_cost_model_entries=${VENDORED_V3_COST_MODEL.length} ok=true`,
  );

  // Exact rational objects (lowest terms), not floats.
  expect(parsed.poolPledgeInfluence).toBeInstanceOf(CborPositiveRational);
  const pledge = parsed.poolPledgeInfluence as CborPositiveRational;
  expect([pledge.num, pledge.den]).toEqual([3n, 10n]);
  expect(parsed.treasuryCut).toBeInstanceOf(CborPositiveRational);
  expect([(parsed.treasuryCut as CborPositiveRational).num, (parsed.treasuryCut as CborPositiveRational).den]).toEqual([
    0n,
    1n,
  ]);

  // Execution budgets keep memory -> mem and steps -> cpu.
  const txBudget = parsed.maxTxExecutionUnits;
  expect(txBudget).toBeInstanceOf(ExBudget);
  expect((txBudget as ExBudget).mem).toBe(14000000n);
  expect((txBudget as ExBudget).cpu).toBe(10000000000n);
});

test("raw map (no delta) preserves the JSON fields; Hydra delta zeros only the seven fee fields", () => {
  const raw = mapProtocolParametersJson(HYDRA_INPUT_PARAMS);
  expect(isProtocolParameters(raw)).toBe(true);
  // Values overwritten by the delta are visible in the unadjusted mapping.
  expect(raw.utxoCostPerByte).toBe(4310);
  expect([(raw.treasuryCut as CborPositiveRational).num, (raw.treasuryCut as CborPositiveRational).den]).toEqual([
    1n,
    5n,
  ]);
  expect(raw.txFeePerByte).toBe(0);
  expect(raw.txFeeFixed).toBe(0);
  // Mapped names for renamed governance fields and thresholds.
  expect(raw.minCommitteSize).toBe(0);
  expect(raw.committeeTermLimit).toBe(365);
  expect(raw.governanceActionValidityPeriod).toBe(30);
  expect(raw.governanceActionDeposit).toBe(100000000000n);
  expect(raw.drepDeposit).toBe(500000000);
  expect(raw.drepActivityPeriod).toBe(20);
  expect(
    (raw.poolVotingThresholds.securityRelevantVotingThresholds as CborPositiveRational).num,
  ).toBe(51n);
  const updateConstitution = raw.drepVotingThresholds.updateConstitution as CborPositiveRational;
  expect([updateConstitution.num, updateConstitution.den]).toEqual([3n, 4n]);

  // With non-zero source fees/prices the delta zeros them and only them.
  const pricedSource = {
    ...HYDRA_INPUT_PARAMS,
    txFeePerByte: 44,
    txFeeFixed: 155381,
    utxoCostPerByte: 4310,
    treasuryCut: 0.2,
    minFeeRefScriptCostPerByte: 15,
    executionUnitPrices: { priceMemory: 0.0577, priceSteps: 0.0000721 },
    maxTxSize: 16384,
  };
  const adjusted = applyHydraLedgerAdjustments(mapProtocolParametersJson(pricedSource));
  expect(adjusted.txFeePerByte).toBe(0);
  expect(adjusted.txFeeFixed).toBe(0);
  expect(adjusted.utxoCostPerByte).toBe(0);
  expect([
    (adjusted.treasuryCut as CborPositiveRational).num,
    (adjusted.treasuryCut as CborPositiveRational).den,
  ]).toEqual([0n, 1n]);
  expect([
    (adjusted.minfeeRefScriptCostPerByte as CborPositiveRational).num,
    (adjusted.minfeeRefScriptCostPerByte as CborPositiveRational).den,
  ]).toEqual([0n, 1n]);
  const prices = adjusted.executionUnitPrices;
  expect(Array.isArray(prices)).toBe(true);
  expect((prices as [CborPositiveRational, CborPositiveRational]).map((p) => [p.num, p.den])).toEqual([
    [0n, 1n],
    [0n, 1n],
  ]);
  // Non-delta fields survive the adjustment untouched.
  expect(adjusted.maxTxSize).toBe(16384);
  expect(adjusted.maxBlockBodySize).toBe(90112);
  expect(isProtocolParameters(adjusted)).toBe(true);
});

test("legacy cardano-cli snake_case parameter names map to the same ledger-ts fields", () => {
  const legacy = {
    ...HYDRA_INPUT_PARAMS,
    min_fee_a: 44,
    min_fee_b: 155381,
    coins_per_utxo_size: 4310,
    price_mem: 0.0577,
    price_step: 0.0000721,
    max_tx_ex_mem: 14000000,
    max_tx_ex_steps: 10000000000,
    max_block_ex_mem: 62000000,
    max_block_ex_steps: 20000000000,
  } as Record<string, unknown>;
  delete legacy["txFeePerByte"];
  delete legacy["txFeeFixed"];
  delete legacy["utxoCostPerByte"];
  delete legacy["executionUnitPrices"];
  delete legacy["maxTxExecutionUnits"];
  delete legacy["maxBlockExecutionUnits"];

  const mapped = mapProtocolParametersJson(legacy);
  expect(isProtocolParameters(mapped)).toBe(true);
  expect(mapped.txFeePerByte).toBe(44);
  expect(mapped.txFeeFixed).toBe(155381);
  expect(mapped.utxoCostPerByte).toBe(4310);
  const prices = mapped.executionUnitPrices as [CborPositiveRational, CborPositiveRational];
  expect([prices[0].num, prices[0].den]).toEqual([577n, 10000n]);
  expect([prices[1].num, prices[1].den]).toEqual([721n, 10000000n]);
  const tx = mapped.maxTxExecutionUnits as ExBudget;
  expect([tx.mem, tx.cpu]).toEqual([14000000n, 10000000000n]);
  const block = mapped.maxBlockExecutionUnits as ExBudget;
  expect([block.mem, block.cpu]).toEqual([62000000n, 20000000000n]);
});

test("cost model keys PlutusV1/V2/V3 rename to PlutusScriptV1/V2/V3; V3 equals vendored 297 entries", () => {
  expect(VENDORED_V3_COST_MODEL.length).toBe(297);
  expect(VENDORED_V3_COST_MODEL.some((entry) => entry < 0)).toBe(true);
  expect(VENDORED_V3_COST_MODEL[0]).toBe(100788);
  expect(VENDORED_V3_COST_MODEL[VENDORED_V3_COST_MODEL.length - 1]).toBe(3);

  const v1 = Array.from({ length: 166 }, (_, index) => index + 1);
  const v2 = Array.from({ length: 175 }, (_, index) => index + 1000);
  const withAllModels = {
    ...HYDRA_INPUT_PARAMS,
    costModels: {
      PlutusV1: v1,
      PlutusV2: v2,
      PlutusV3: VENDORED_V3_COST_MODEL,
    },
  };
  const mapped = mapProtocolParametersJson(withAllModels);
  expect(isProtocolParameters(mapped)).toBe(true);
  const models = mapped.costModels as unknown as {
    PlutusScriptV1: number[];
    PlutusScriptV2: number[];
    PlutusScriptV3: number[];
  };
  expect(models.PlutusScriptV1).toEqual(v1);
  expect(models.PlutusScriptV2).toEqual(v2);
  expect(models.PlutusScriptV3).toEqual(VENDORED_V3_COST_MODEL);
  expect(models.PlutusScriptV3.length).toBe(297);
});

test("vendored hydra-tx genesis file loads its 297-entry PlutusV3 cost model", () => {
  const costModels = loadHydraCostModelGenesisFile(VENDORED_GENESIS_PATH);
  const models = costModels as unknown as { PlutusScriptV3: number[] };
  expect(models.PlutusScriptV3).toEqual(VENDORED_V3_COST_MODEL);
  expect(models.PlutusScriptV3.length).toBe(297);
});

test("Hydra LedgerEnv equals hydra-node newLedgerEnv fields (slot 0, ix 0, empty account, epochNo Nothing)", () => {
  const params = parseHydraProtocolParametersJson(JSON.stringify(HYDRA_INPUT_PARAMS));
  const env = newHydraLedgerEnv(params);
  expect(env.ledgerSlotNo).toBe(0);
  expect(env.ledgerIx).toBe(0);
  expect(env.ledgerAccount.treasury).toBe(0n);
  expect(env.ledgerAccount.reserves).toBe(0n);
  expect(env.ledgerEpochNo).toBeNull();
  expect(env.ledgerPp).toBe(params);

  // The file loader produces exactly the same env (through the Hydra delta).
  const dir = mkdtempSync(join(tmpdir(), "hydra-ts-ledger-params-"));
  try {
    const file = join(dir, "protocol-parameters.json");
    writeFileSync(file, `${JSON.stringify(HYDRA_INPUT_PARAMS)}\n`);
    const fromFile = loadHydraLedgerEnvFile(file);
    expect(fromFile.ledgerSlotNo).toBe(env.ledgerSlotNo);
    expect(fromFile.ledgerIx).toBe(env.ledgerIx);
    expect(fromFile.ledgerAccount.treasury).toBe(0n);
    expect(fromFile.ledgerAccount.reserves).toBe(0n);
    expect(fromFile.ledgerEpochNo).toBeNull();
    expectEveryFieldEqualsGolden(
      plainProtocolParameters(fromFile.ledgerPp),
      GOLDEN_HYDRA_LEDGER_PARAMS as unknown as Record<string, unknown>,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function expectLedgerParamsError(fn: () => unknown, fieldContains: string): LedgerParamsError {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(LedgerParamsError);
    const paramsError = error as LedgerParamsError;
    expect(paramsError.field).toContain(fieldContains);
    expect(paramsError.message).toContain(fieldContains);
    return paramsError;
  }
  throw new Error("expected LedgerParamsError, but nothing was thrown");
}

test("a malformed param file fails with the field name in the error", () => {
  const missingMaxTxSize: Record<string, unknown> = { ...HYDRA_INPUT_PARAMS };
  delete missingMaxTxSize["maxTxSize"];

  const dir = mkdtempSync(join(tmpdir(), "hydra-ts-ledger-params-bad-"));
  try {
    const file = join(dir, "protocol-parameters.json");
    writeFileSync(file, JSON.stringify(missingMaxTxSize));
    const error = expectLedgerParamsError(() => loadHydraProtocolParametersFile(file), "maxTxSize");
    expect(error.field).toBe("maxTxSize");
    expect(error.message).toMatch(/protocol parameter "maxTxSize": missing required field/);
    console.log(`event=ledger_params_invalid field=${error.field} ok=true`);

    const badPrice: Record<string, unknown> = {
      ...HYDRA_INPUT_PARAMS,
      executionUnitPrices: { priceMemory: 0, priceSteps: "fast" },
    };
    writeFileSync(file, JSON.stringify(badPrice));
    expectLedgerParamsError(() => loadHydraProtocolParametersFile(file), "executionUnitPrices.priceSteps");

    const badCostEntry: Record<string, unknown> = {
      ...HYDRA_INPUT_PARAMS,
      costModels: { PlutusV3: [...VENDORED_V3_COST_MODEL.slice(0, 255), "not-an-int"] },
    };
    writeFileSync(file, JSON.stringify(badCostEntry));
    expectLedgerParamsError(() => loadHydraProtocolParametersFile(file), "costModels.PlutusV3[255]");

    const badThreshold: Record<string, unknown> = {
      ...HYDRA_INPUT_PARAMS,
      poolVotingThresholds: {
        committeeNoConfidence: 0.51,
        committeeNormal: 0.51,
        hardForkInitiation: 0.51,
        motionNoConfidence: 0.51,
      },
    };
    writeFileSync(file, JSON.stringify(badThreshold));
    expectLedgerParamsError(() => loadHydraProtocolParametersFile(file), "poolVotingThresholds.ppSecurityGroup");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("malformed cost-model genesis and JSON syntax errors name the field", () => {
  expectLedgerParamsError(
    () => parseHydraProtocolParametersJson("{ not json"),
    "$json",
  );
  const badGenesis = expectLedgerParamsError(
    () => loadHydraCostModelGenesisFile(join(REPO_ROOT, "package.json")),
    "plutusV3CostModel",
  );
  // package.json has no plutusV3CostModel key -> missing-field error names it.
  expect(badGenesis.message).toContain("plutusV3CostModel");
});
