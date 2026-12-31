/**
 * Slice 11 gate entry point — L2 applyTx phase-1 tests.
 *
 * Golden sources:
 *  - `conformance/vectors/ledger.json` (frozen slice-03 corpus): 5 Conway tx
 *    CBOR samples from upstream `hydra-tx/golden/ReasonablySized (Tx ConwayEra).json`
 *    at cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525. The
 *    file is inputs-only (upstream applyTx tests are property-based); each
 *    sample's body hash equals the frozen `txId`, and applied to the empty UTxO
 *    (no resolved inputs) all 5 reject with the `unknown_input` class and an
 *    empty UTxO delta. Slice 13 appends result-vector goldens.
 *  - Slice-10 Hydra ledger params golden (`hydra-cluster/config/protocol-parameters.json`
 *    values at the pinned commit with `HydraNode.preparePParams` zeroing): use
 *    the same zeroed fee fields here (txFeePerByte=0, txFeeFixed=0,
 *    executionUnitPrices=[0,0], utxoCostPerByte=0, treasuryCut=0,
 *    minFeeRefScriptCostPerByte=0), so minFee = 0 and no fee is charged.
 *
 * Synthesised fixtures use address/key hash = blake2b_224(Ed25519 vkey) and a
 * deterministic 32-byte seed; witnesses are signed over the tx body hash.
 */
import { describe, expect, test } from "bun:test";
import { CborPositiveRational } from "@harmoniclabs/cbor";
import {
  Address,
  ByronAddress,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  Script,
  Signature,
  TxOutRef,
  Value,
  VKeyWitness,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { applyTx, decodeLedgerTx } from "../src/ledger/applyTx";
import {
  loadHydraCostModelGenesisFile,
  type HydraLedgerEnv,
} from "../src/ledger/params";
import { minFeeForTx } from "../src/ledger/rules/params";
import {
  MAX_REF_SCRIPT_SIZE_PER_TX,
  checkRefScriptSizeStage,
} from "../src/ledger/rules/utxo";
import { analyzeWitnesses } from "../src/ledger/rules/witnesses";

const ROOT = join(import.meta.dir, "..");
const VENDORED_GENESIS_PATH = join(ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json");
const V3_COST_MODEL = loadHydraCostModelGenesisFile(VENDORED_GENESIS_PATH);

const zeroRational = (): CborPositiveRational => new CborPositiveRational(0, 1);

/** The seven Hydra zero-fee delta fields from the slice-10 golden params. */
const GOLDEN_HYDRA_FEE_FIELDS = {
  txFeePerByte: 0,
  txFeeFixed: 0,
  utxoCostPerByte: 0,
  treasuryCut: zeroRational(),
  executionUnitPrices: [zeroRational(), zeroRational()] as [CborPositiveRational, CborPositiveRational],
  minfeeRefScriptCostPerByte: zeroRational(),
};

const GOLDEN_HYDRA_PP = {
  ...GOLDEN_HYDRA_FEE_FIELDS,
  maxBlockBodySize: 90112,
  maxTxSize: 10250,
  maxBlockHeaderSize: 1100,
  stakeAddressDeposit: 2_000_000,
  stakePoolDeposit: 500_000_000,
  poolRetireMaxEpoch: 18,
  stakePoolTargetNum: 500,
  poolPledgeInfluence: new CborPositiveRational(3, 10),
  monetaryExpansion: new CborPositiveRational(3, 1000),
  minPoolCost: 170_000_000,
  costModels: V3_COST_MODEL,
  maxValueSize: 5000,
  collateralPercentage: 150,
  maxCollateralInputs: 3,
  drepDeposit: 500_000_000,
  protocolVersion: { major: 11, minor: 0 },
} as unknown as ProtocolParameters;

const GOLDEN_HYDRA_ENV: HydraLedgerEnv = {
  ledgerSlotNo: 0,
  ledgerIx: 0,
  ledgerAccount: { treasury: 0n, reserves: 0n },
  ledgerPp: GOLDEN_HYDRA_PP,
  ledgerEpochNo: null,
};

function envWith(overrides: Record<string, unknown>): HydraLedgerEnv {
  return {
    ...GOLDEN_HYDRA_ENV,
    ledgerPp: {
      ...(GOLDEN_HYDRA_PP as unknown as Record<string, unknown>),
      ...overrides,
    } as unknown as ProtocolParameters,
  };
}

// Deterministic Ed25519 fixtures (key hash = blake2b_224 of the vkey, as
// cardano-ledger's VKey.hash / Shelley address credential).
const SEED_A = new Uint8Array(32).fill(7);
const PUB_A = deriveEd25519PublicKey_sync(SEED_A);
const KH_A = new Uint8Array(blake2b_224(PUB_A));
const ADDR_A = Address.testnet(Credential.keyHash(KH_A));

const SEED_B = new Uint8Array(32).fill(9);
const PUB_B = deriveEd25519PublicKey_sync(SEED_B);
const KH_B = new Uint8Array(blake2b_224(PUB_B));
const ADDR_B = Address.testnet(Credential.keyHash(KH_B));

function refOf(seedByte: number, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(seedByte)), index });
}

function lovelace(quantity: bigint): Value {
  return Value.lovelaces(quantity);
}

function txOut(address: Address | ByronAddress, value: Value, refScript?: Script): ConwayTxOut {
  return new ConwayTxOut({
    address,
    value,
    ...(refScript === undefined ? {} : { refScript }),
  });
}

function conwayUtxo(input: { ref: TxOutRef; out: ConwayTxOut }): ConwayUTxO {
  return new ConwayUTxO({ utxoRef: input.ref, resolved: input.out });
}

interface TxFixture {
  readonly tx: ConwayTx;
  readonly body: ConwayTxBody;
  readonly utxo: Map<string, ConwayTxOut>;
  readonly spendKey: string;
}

function buildTx(options: {
  readonly input: { ref: TxOutRef; out: ConwayTxOut };
  readonly outputs: ConwayTxOut[];
  readonly fee?: bigint;
  readonly ttl?: bigint;
  readonly validityIntervalStart?: bigint;
  readonly sign?: boolean;
  readonly collateral?: Array<{ ref: TxOutRef; out: ConwayTxOut }>;
  readonly refInputs?: Array<{ ref: TxOutRef; out: ConwayTxOut }>;
  readonly witnesses?: ConwayTxWitnessSet;
}): TxFixture {
  const collateralInputs = options.collateral?.map(conwayUtxo);
  const refInputs = options.refInputs?.map(conwayUtxo);
  const body = new ConwayTxBody({
    inputs: [conwayUtxo(options.input)],
    outputs: options.outputs,
    fee: options.fee ?? 0n,
    ...(options.ttl === undefined ? {} : { ttl: options.ttl }),
    ...(options.validityIntervalStart === undefined ? {} : { validityIntervalStart: options.validityIntervalStart }),
    ...(collateralInputs === undefined ? {} : { collateralInputs }),
    ...(refInputs === undefined ? {} : { refInputs }),
  });
  const witnesses = options.witnesses ?? new ConwayTxWitnessSet({});
  const tx = new ConwayTx({ body, witnesses });
  if (options.sign !== false && options.witnesses === undefined) tx.signWith(SEED_A);
  const utxo = new Map<string, ConwayTxOut>();
  utxo.set(options.input.ref.toString(), options.input.out);
  for (const collateral of options.collateral ?? []) utxo.set(collateral.ref.toString(), collateral.out);
  for (const refInput of options.refInputs ?? []) utxo.set(refInput.ref.toString(), refInput.out);
  return { tx, body, utxo, spendKey: options.input.ref.toString() };
}

function paymentFixture(
  amountIn: bigint,
  amountOut: bigint,
  options: {
    readonly seedByte?: number;
    readonly fee?: bigint;
    readonly ttl?: bigint;
    readonly validityIntervalStart?: bigint;
    readonly sign?: boolean;
    readonly outAddress?: Address;
  } = {},
): TxFixture {
  const ref = refOf(options.seedByte ?? 0x41);
  return buildTx({
    input: { ref, out: txOut(options.outAddress ?? ADDR_A, lovelace(amountIn)) },
    outputs: [txOut(ADDR_B, lovelace(amountOut))],
    fee: options.fee ?? 0n,
    ...(options.ttl === undefined ? {} : { ttl: options.ttl }),
    ...(options.validityIntervalStart === undefined
      ? {}
      : { validityIntervalStart: options.validityIntervalStart }),
    ...(options.sign === undefined ? {} : { sign: options.sign }),
  });
}

// ---------------------------------------------------------------------------
// Golden ledger vectors
// ---------------------------------------------------------------------------

interface LedgerDoc {
  readonly samples: ReadonlyArray<{ readonly txId: string; readonly cborHex: string; readonly cborBytes: number }>;
}

const LEDGER_DOC = JSON.parse(
  readFileSync(join(ROOT, "conformance", "vectors", "ledger.json"), "utf8"),
) as LedgerDoc;

describe("golden ledger vectors (conformance/vectors/ledger.json)", () => {
  test("5 frozen Conway txs decode to golden txId and reject unresolved inputs with empty UTxO delta", () => {
    expect(LEDGER_DOC.samples.length).toBe(5);
    for (const sample of LEDGER_DOC.samples) {
      const tx = decodeLedgerTx(sample.cborHex);
      expect(tx.txId).toBe(sample.txId);
      expect(tx.txSize).toBe(sample.cborBytes);
      // Golden expectation derived from the vector body: every input the tx
      // touches (spent ∪ collateral ∪ reference) is absent from the empty set.
      const expectedMissing =
        tx.body.inputs.length +
        (tx.body.collateralInputs?.length ?? 0) +
        (tx.body.refInputs?.length ?? 0);
      expect(expectedMissing).toBeGreaterThan(0);
      const result = applyTx(0, new Map(), tx, GOLDEN_HYDRA_ENV);
      expect(result.error?.rule).toBe("unknown_input");
      expect(result.error?.class).toBe("unknown_input");
      expect(result.error?.details?.missingCount).toBe(expectedMissing);
      expect(result.error?.message.startsWith("BadInputsUTxO")).toBe(true);
      expect(result.utxo.size).toBe(0);
    }
  });

  test("valid payment delta is inputs removed + produced outputs (golden identity, fee 0)", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n);
    const result = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error).toBeUndefined();
    const producedKey = `${fixture.body.hash.toString()}#0`;
    expect(result.utxo.size).toBe(1);
    expect(result.error?.rule).toBeUndefined();
    expect(result.utxo.has(fixture.spendKey)).toBe(false);
    expect(result.utxo.get(producedKey)?.value.lovelaces).toBe(2_000_000n);
    expect([...result.utxo.keys()]).toEqual([producedKey]);
  });
});

// ---------------------------------------------------------------------------
// Acceptance 2: each rejection names its rule
// ---------------------------------------------------------------------------

describe("rejections name the rule", () => {
  test("unknown input", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n);
    const result = applyTx(0, new Map(), fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error?.rule).toBe("unknown_input");
    expect(result.error?.class).toBe("unknown_input");
    expect(result.error?.message).toContain("BadInputsUTxO");
    expect(result.error?.details?.missingCount).toBe(1);
    expect(result.utxo.size).toBe(0);
  });

  test("unbalanced value", () => {
    const fixture = paymentFixture(2_000_000n, 1_000_000n);
    const result = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error?.rule).toBe("unbalanced_value");
    expect(result.error?.class).toBe("unbalanced_value");
    expect(result.error?.message).toContain("value not conserved");
    expect(result.error?.message).toContain("lovelace: consumed 2000000");
    expect(result.utxo.get(fixture.spendKey)?.value.lovelaces).toBe(2_000_000n);
  });

  test("missing witness", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n, { sign: false });
    const result = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error?.rule).toBe("missing_witness");
    expect(result.error?.class).toBe("missing_witness");
    expect(result.error?.message).toContain("MissingVKeyWitnessesUTXOW");
    expect(result.utxo.size).toBe(1);
    expect(result.utxo.has(fixture.spendKey)).toBe(true);
  });

  test("invalid witness signature", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n);
    const signed = fixture.tx.witnesses.vkeyWitnesses?.[0];
    expect(signed).toBeDefined();
    if (signed === undefined) return;
    const bad = Uint8Array.from(signed.signature.toBuffer());
    bad[0] = (bad[0] ?? 0) ^ 0x01;
    const witnesses = new ConwayTxWitnessSet({
      vkeyWitnesses: [new VKeyWitness({ vkey: signed.vkey, signature: new Signature(bad) })],
    });
    const tx = new ConwayTx({ body: fixture.body, witnesses });
    const result = applyTx(0, fixture.utxo, tx, GOLDEN_HYDRA_ENV);
    expect(result.error?.rule).toBe("invalid_witness_signature");
    expect(result.error?.message).toContain("InvalidWitsUTXOW");
  });

  test("expired validity bound (ttl is exclusive) and not-yet-valid start", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n, { ttl: 10n });
    const before = applyTx(9, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(before.error).toBeUndefined();
    expect(before.utxo.size).toBe(1);

    const atBound = applyTx(10, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(atBound.error?.rule).toBe("validity_expired");
    expect(atBound.error?.class).toBe("validity_expired");
    expect(atBound.error?.message).toContain("OutsideValidityIntervalUTxO");
    expect(atBound.error?.details?.ttl).toBe("10");
    expect(atBound.utxo.has(fixture.spendKey)).toBe(true);

    const future = paymentFixture(2_000_000n, 2_000_000n, { validityIntervalStart: 20n });
    const notYet = applyTx(19, future.utxo, future.tx, GOLDEN_HYDRA_ENV);
    expect(notYet.error?.rule).toBe("validity_not_yet_valid");
    expect(notYet.error?.message).toContain("not yet valid");
  });
});

// ---------------------------------------------------------------------------
// Acceptance 3: no fees charged under Hydra params
// ---------------------------------------------------------------------------

describe("no fees charged under Hydra golden params", () => {
  test("fee fields are zero from the slice-10 golden delta and minFee is 0 (fee field unused by the fee rule)", () => {
    expect(GOLDEN_HYDRA_FEE_FIELDS.txFeePerByte).toBe(0);
    expect(GOLDEN_HYDRA_FEE_FIELDS.txFeeFixed).toBe(0);
    expect(GOLDEN_HYDRA_FEE_FIELDS.utxoCostPerByte).toBe(0);
    expect(GOLDEN_HYDRA_FEE_FIELDS.treasuryCut.num).toBe(0n);
    expect(GOLDEN_HYDRA_FEE_FIELDS.treasuryCut.den).toBe(1n);
    expect(GOLDEN_HYDRA_FEE_FIELDS.executionUnitPrices[0].num).toBe(0n);
    expect(GOLDEN_HYDRA_FEE_FIELDS.executionUnitPrices[1].num).toBe(0n);
    expect(GOLDEN_HYDRA_FEE_FIELDS.minfeeRefScriptCostPerByte.num).toBe(0n);

    // Large tx size, non-zero ex units and 128 KiB of reference scripts still
    // cost 0: the fee rule charges nothing under Hydra params.
    const min = minFeeForTx(
      GOLDEN_HYDRA_PP,
      9000,
      { mem: 14_000_000n, steps: 10_000_000_000n },
      128 * 1024,
    );
    expect(min.total).toBe(0n);
    expect(min.sizeFee).toBe(0n);
    expect(min.scriptFee).toBe(0n);
    expect(min.refScriptFee).toBe(0n);
  });

  test("fee-0 payment passes with full value preserved; L1 feeFixed rejects fee_below_min", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n, { fee: 0n });
    const hydra = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(hydra.error).toBeUndefined();
    // No fee subtracted: output keeps the whole input value.
    const produced = hydra.utxo.get(`${fixture.body.hash.toString()}#0`);
    expect(produced?.value.lovelaces).toBe(2_000_000n);

    const l1 = envWith({ txFeeFixed: 155_000 });
    const rejected = applyTx(0, fixture.utxo, fixture.tx, l1);
    expect(rejected.error?.rule).toBe("fee_below_min");
    expect(rejected.error?.class).toBe("fee_below_min");
    expect(rejected.error?.message).toContain("FeeTooSmallUTxO");
    expect(rejected.utxo.size).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// min-UTxO, output size, reference scripts, collateral
// ---------------------------------------------------------------------------

describe("output and collateral rules", () => {
  test("min-UTxO: 1 lovelace output passes under Hydra utxoCostPerByte=0, rejects with L1 cost", () => {
    const fixture = paymentFixture(1n, 1n, { seedByte: 0x51 });
    const hydra = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(hydra.error).toBeUndefined();
    expect(hydra.utxo.get(`${fixture.body.hash.toString()}#0`)?.value.lovelaces).toBe(1n);

    const l1 = envWith({ utxoCostPerByte: 4310 });
    const rejected = applyTx(0, fixture.utxo, fixture.tx, l1);
    expect(rejected.error?.rule).toBe("min_utxo_violation");
    expect(rejected.error?.message).toContain("BabbageOutputTooSmallUTxO");
    expect(rejected.error?.details?.min).toBeDefined();
    expect(rejected.utxo.has(fixture.spendKey)).toBe(true);
  });

  test("output value size limit (maxValueSize) rejects oversized multi-asset output", () => {
    const policy = "aa".repeat(28);
    const value = Value.add(Value.lovelaces(2_000_000n), Value.singleAsset(policy, new Uint8Array([1, 2, 3]), 5n));
    const fixture = buildTx({
      input: { ref: refOf(0x61), out: txOut(ADDR_A, value) },
      outputs: [txOut(ADDR_B, value)],
      fee: 0n,
    });
    const golden = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(golden.error).toBeUndefined();
    expect(golden.utxo.get(`${fixture.body.hash.toString()}#0`)?.value.toUnits()).toHaveLength(2);

    const tight = envWith({ maxValueSize: 20 });
    const rejected = applyTx(0, fixture.utxo, fixture.tx, tight);
    expect(rejected.error?.rule).toBe("output_too_big");
    expect(rejected.error?.message).toContain("OutputTooBigUTxO");
  });

  test("reference script on a reference input satisfies a native script-locked spend; ref-script fee stays 0", () => {
    const keyHashHex = Buffer.from(KH_A).toString("hex");
    const script = Script.native({ type: "sig", keyHash: keyHashHex });
    const scriptAddress = Address.testnet(Credential.script(script.hash));
    const spendRef = refOf(0x71);
    const refInputRef = refOf(0x72);
    const scriptOut = txOut(scriptAddress, lovelace(2_000_000n));
    const refOut = txOut(ADDR_A, lovelace(2_000_000n), script);
    const fixture = buildTx({
      input: { ref: spendRef, out: scriptOut },
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      refInputs: [{ ref: refInputRef, out: refOut }],
      fee: 0n,
    });

    const resolved = new Map<string, ConwayTxOut>([
      [spendRef.toString(), scriptOut],
      [refInputRef.toString(), refOut],
    ]);
    const analysis = analyzeWitnesses(fixture.body, resolved, fixture.tx.witnesses);
    expect(analysis.refScriptHashes.has(script.hash.toString().toLowerCase())).toBe(true);
    expect(analysis.refScriptBytes).toBeGreaterThan(0);
    expect(analysis.runsPlutus).toBe(false);
    expect(analysis.failures).toEqual([]);

    const result = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error).toBeUndefined();
    const producedKey = `${fixture.body.hash.toString()}#0`;
    // Spend input removed; reference input stays unspent; produced output added.
    expect(result.utxo.size).toBe(2);
    expect(result.utxo.has(fixture.spendKey)).toBe(false);
    expect(result.utxo.has(refInputRef.toString())).toBe(true);
    expect(result.utxo.has(producedKey)).toBe(true);
  });

  test("reference script size limit (ConwayTxRefScriptsSizeTooBig)", () => {
    const over = checkRefScriptSizeStage(MAX_REF_SCRIPT_SIZE_PER_TX + 1);
    expect(over).toHaveLength(1);
    expect(over[0]?.rule).toBe("reference_script_too_big");
    expect(over[0]?.message).toContain("ConwayTxRefScriptsSizeTooBig");
    expect(checkRefScriptSizeStage(MAX_REF_SCRIPT_SIZE_PER_TX)).toEqual([]);
  });

  test("collateral presence: Plutus script spend requires collateral; key collateral + Plutus witness passes", () => {
    const plutus = Script.plutusV3(new Uint8Array([1, 2, 3]));
    const scriptAddress = Address.testnet(Credential.script(plutus.hash));
    const spendRef = refOf(0x81);
    const collateralRef = refOf(0x82);
    const scriptOut = txOut(scriptAddress, lovelace(2_000_000n));
    const collateralOut = txOut(ADDR_A, lovelace(2_000_000n));

    const withoutCollateral = buildTx({
      input: { ref: spendRef, out: scriptOut },
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      fee: 0n,
      witnesses: new ConwayTxWitnessSet({ plutusV3Scripts: [plutus] }),
      sign: false,
    });
    const missing = applyTx(0, withoutCollateral.utxo, withoutCollateral.tx, GOLDEN_HYDRA_ENV);
    expect(missing.error?.rule).toBe("missing_collateral");
    expect(missing.error?.message).toContain("collateral inputs");

    const withCollateral = buildTx({
      input: { ref: spendRef, out: scriptOut },
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      collateral: [{ ref: collateralRef, out: collateralOut }],
      fee: 0n,
      witnesses: new ConwayTxWitnessSet({ plutusV3Scripts: [plutus] }),
    });
    // Sign after building the fixture: the collateral key (ADDR_A) must witness.
    withCollateral.tx.signWith(SEED_A);
    const accepted = applyTx(0, withCollateral.utxo, withCollateral.tx, GOLDEN_HYDRA_ENV);
    expect(accepted.error).toBeUndefined();
    // Spend input consumed, collateral remains unspent (phase-1 valid), output added.
    expect(accepted.utxo.has(withCollateral.spendKey)).toBe(false);
    expect(accepted.utxo.has(collateralRef.toString())).toBe(true);
    expect(accepted.utxo.has(`${withCollateral.body.hash.toString()}#0`)).toBe(true);
    expect(accepted.utxo.size).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// Hydra-specific post-ledger checks
// ---------------------------------------------------------------------------

describe("Hydra.Ledger.Cardano post-ledger checks", () => {
  test("rejects an output reusing a TxIn name already in the UTxO set", () => {
    const fixture = paymentFixture(2_000_000n, 2_000_000n, { seedByte: 0x91 });
    const producedKey = `${fixture.body.hash.toString()}#0`;
    const occupied = new Map(fixture.utxo);
    occupied.set(producedKey, txOut(ADDR_B, lovelace(1n)));
    const result = applyTx(0, occupied, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error?.rule).toBe("reused_output_name");
    expect(result.error?.message).toMatch(/^transaction produces outputs under names already in the UTxO set:/);
    expect(result.error?.details?.reused).toEqual([producedKey]);
    expect(result.utxo.size).toBe(2);
  });

  test("rejects an otherwise valid payment to a Byron output as unrepresentable on chain", () => {
    const byron = ByronAddress.fromPublicKey(new Uint8Array(64).fill(1));
    const fixture = buildTx({
      input: { ref: refOf(0xa1), out: txOut(ADDR_A, lovelace(2_000_000n)) },
      outputs: [txOut(byron, lovelace(2_000_000n))],
      fee: 0n,
    });
    const result = applyTx(0, fixture.utxo, fixture.tx, GOLDEN_HYDRA_ENV);
    expect(result.error?.rule).toBe("unrepresentable_output");
    expect(result.error?.class).toBe("unrepresentable_output");
    expect(result.error?.message).toBe("transaction creates an output that cannot be represented on chain");
  });
});
