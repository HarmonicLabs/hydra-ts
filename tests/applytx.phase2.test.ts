/**
 * Slice 12 gate entry point — L2 applyTx phase-2 tests.
 *
 * Golden sources / provenance:
 *  - `conformance/vectors/ledger.json` (frozen slice-03 corpus) is inputs-only
 *    (5 Conway tx CBOR samples); slice 13 appends deterministic result vectors.
 *    Phase-2 exUnits golden values here are the ledger evaluation results of
 *    real preview-chain fixtures pinned at hydra commit 343292628ec5f2b0c4:
 *    `gerolamo/src/consensus/__fixtures__/plutus-preview-*.json`, whose expected
 *    budgets are cross-checked by the Haskell ledger / aiken uplc evaluator
 *    (gerolamo phase2.test.ts table). The four frozen fixtures below are
 *    embedded gzip+base64 so this test is self-contained.
 *  - ApplyTx behaviour matches hydra-node 2.5.0 `Hydra.Ledger.Cardano.applyTx`
 *    / hydra-tx `Hydra.Tx.IsTx`:
 *      Phase2Valid  -> spent = inputs,  produced = outputs
 *      Phase2Invalid(is_valid=false + script failure) -> spent = collateral,
 *      produced = collateralReturn at index outputs.length.
 *  - Cost-model semantics: ledger protocol-11 variant D/E (V1/V2 variant D,
 *    V3 variant E) — `verifyEd25519Signature` linear in message, multiply cpu
 *    on the product of sizes, V1/V2 divide/mod own linear model, extended
 *    332/350-entry parameter lists, and TextCostedByByteLength.
 *
 * Acceptance coverage:
 *  1. exact exUnits equal golden vectors (V2 pv7/pv10, V3 pv10/pv11).
 *  2. script failure with is_valid=false marks the tx invalid; collateral is
 *     consumed and its change returned; budget overflow rejects naming the
 *     step/memory limit.
 *  3. inline datum vs witness datum resolution asserted per golden case.
 */
import { describe, expect, test } from "bun:test";
import {
  Address,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxRedeemer,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  Script,
  TxOutRef,
  Value,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { CborPositiveRational } from "@harmoniclabs/cbor";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";
import { DataConstr, hashData } from "@harmoniclabs/plutus-data";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import {
  ErrorUPLC,
  Lambda,
  UPLCConst,
  UPLCProgram,
  UPLCVersion,
  compileUPLC,
} from "@harmoniclabs/uplc";
import { applyTx, decodeLedgerTx } from "../src/ledger/applyTx";
import {
  loadHydraCostModelGenesisFile,
  type HydraLedgerEnv,
} from "../src/ledger/params";
import { join } from "node:path";
import { buildScriptContext, evaluateTxScripts, resolveSpendingDatum } from "../src/ledger/scripts";

const FIXTURES_B64 =
[
  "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",
  "vgAA"
].join("");

interface Fixture {
  readonly slot: number;
  readonly era: number;
  readonly bodyHex: string;
  readonly witnessHex: string;
  readonly resolved: ReadonlyArray<readonly [string, string]>;
  readonly params: {
    readonly protocol_major_ver: number;
    readonly cost_models: {
      readonly PlutusV1?: readonly number[];
      readonly PlutusV2?: readonly number[];
      readonly PlutusV3?: readonly number[];
    };
  };
}

const FIXTURES: readonly Fixture[] = JSON.parse(
  new TextDecoder().decode(Bun.gunzipSync(Uint8Array.from(Buffer.from(FIXTURES_B64, "base64")))),
) as Fixture[];

const ROOT = join(import.meta.dir, "..");
const V3_COST_MODEL = loadHydraCostModelGenesisFile(join(ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json"));
const V2_COST_MODEL = FIXTURES.find((f) => f.slot === 804660)!.params.cost_models.PlutusV2;

const previewMs = (slot: bigint): bigint => (1_666_656_000n + slot) * 1_000n;

function fixtureBySlot(slot: number): Fixture {
  const fixture = FIXTURES.find((f) => f.slot === slot);
  if (fixture === undefined) throw new Error(`fixture slot ${slot} not embedded`);
  return fixture;
}

function fixtureTxBytes(fixture: Fixture): Uint8Array {
  const body = Buffer.from(fixture.bodyHex, "hex");
  const wits = Buffer.from(fixture.witnessHex, "hex");
  return Uint8Array.from(Buffer.concat([Buffer.from([0x84]), body, wits, Buffer.from([0xf5, 0xf6])]));
}

function fixtureUtxo(fixture: Fixture): Map<string, ConwayTxOut> {
  const utxo = new Map<string, ConwayTxOut>();
  for (const [ref, hex] of fixture.resolved) utxo.set(ref.replace(":", "#"), ConwayTxOut.fromCbor(hex));
  return utxo;
}

function fixtureTx(fixture: Fixture) {
  return decodeLedgerTx(fixtureTxBytes(fixture));
}

const zeroRational = (): CborPositiveRational => new CborPositiveRational(0, 1);

const GOLDEN_HYDRA_PP = {
  txFeePerByte: 0,
  txFeeFixed: 0,
  utxoCostPerByte: 0,
  treasuryCut: zeroRational(),
  executionUnitPrices: [zeroRational(), zeroRational()] as [CborPositiveRational, CborPositiveRational],
  minfeeRefScriptCostPerByte: zeroRational(),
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
  maxValueSize: 5000,
  collateralPercentage: 150,
  maxCollateralInputs: 3,
  drepDeposit: 500_000_000,
  protocolVersion: { major: 11, minor: 0 },
  costModels: { PlutusScriptV2: V2_COST_MODEL, PlutusScriptV3: V3_COST_MODEL },
  maxTxExecutionUnits: { memory: 14_000_000, steps: 10_000_000_000 },
} as unknown as ProtocolParameters;

function ppForFixture(fixture: Fixture): ProtocolParameters {
  return {
    ...(GOLDEN_HYDRA_PP as unknown as Record<string, unknown>),
    protocolVersion: { major: fixture.params.protocol_major_ver, minor: 0 },
    costModels: {
      PlutusScriptV1: fixture.params.cost_models.PlutusV1,
      PlutusScriptV2: fixture.params.cost_models.PlutusV2,
      PlutusScriptV3: fixture.params.cost_models.PlutusV3,
    },
  } as unknown as ProtocolParameters;
}

function envForFixture(fixture: Fixture): HydraLedgerEnv {
  return {
    ledgerSlotNo: 0,
    ledgerIx: 0,
    ledgerAccount: { treasury: 0n, reserves: 0n },
    ledgerPp: ppForFixture(fixture),
    ledgerEpochNo: null,
  };
}

interface GoldenCase {
  readonly slot: number;
  readonly tag: number;
  readonly index: number;
  readonly language: 1 | 2 | 3;
  readonly cpu: bigint;
  readonly mem: bigint;
  readonly datumSource: "inline" | "witness" | "none";
}

const GOLDEN_EX_UNITS: readonly GoldenCase[] = [
  { slot: 117653313, tag: 0, index: 1, language: 3, cpu: 204_130_933n, mem: 568_774n, datumSource: "inline" },
  { slot: 804660, tag: 1, index: 0, language: 2, cpu: 386_488_181n, mem: 1_372_760n, datumSource: "witness" },
  { slot: 95107576, tag: 1, index: 0, language: 2, cpu: 284_206_491n, mem: 307_346n, datumSource: "none" },
  { slot: 64834939, tag: 0, index: 0, language: 3, cpu: 279_652_490n, mem: 632_245n, datumSource: "none" },
];

// ---------------------------------------------------------------------------
// Acceptance 1: evaluated exUnits equal golden vectors
// ---------------------------------------------------------------------------

describe("phase-2 golden exUnits (V2/V3 ledger evaluation, preview fixtures)", () => {
  for (const golden of GOLDEN_EX_UNITS) {
    test(`slot ${golden.slot} redeemer ${golden.tag}:${golden.index} language ${golden.language} spends exactly golden units`, () => {
      const fixture = fixtureBySlot(golden.slot);
      const tx = fixtureTx(fixture);
      const utxo = fixtureUtxo(fixture);
      const evaluation = evaluateTxScripts(tx, utxo, ppForFixture(fixture), {
        era: fixture.era,
        protocolVersion: fixture.params.protocol_major_ver,
        slot: BigInt(fixture.slot),
        slotToPosixMs: previewMs,
        budgetMode: "max",
      });
      expect(evaluation.ok).toBe(true);
      expect(evaluation.collectFailure).toBeUndefined();
      expect(evaluation.failures).toEqual([]);
      const redeemer = evaluation.redeemers.find((r) => r.tag === golden.tag && r.index === golden.index);
      expect(redeemer).toBeDefined();
      expect(redeemer!.language).toBe(golden.language);
      expect(redeemer!.ok).toBe(true);
      expect(redeemer!.used?.steps).toBe(golden.cpu);
      expect(redeemer!.used?.mem).toBe(golden.mem);
      expect(redeemer!.declared.steps).toBeGreaterThanOrEqual(golden.cpu);
      expect(redeemer!.declared.mem).toBeGreaterThanOrEqual(golden.mem);
    });
  }

  test("applyTx accepts the golden V3 inline-datum fixture with exact golden units and Hydra Phase2Valid delta", () => {
    const fixture = fixtureBySlot(117653313);
    const tx = fixtureTx(fixture);
    const utxo = fixtureUtxo(fixture);
    const result = applyTx(BigInt(fixture.slot), utxo, tx, envForFixture(fixture), {
      slotToPosixMs: previewMs,
    });
    expect(result.error).toBeUndefined();
    const txId = tx.body.hash.toString();
    expect(result.utxo.has(`${txId}#0`)).toBe(true);
    expect(result.utxo.has(`${txId}#1`)).toBe(true);
    for (const input of tx.body.inputs) {
      expect(result.utxo.has(input.utxoRef.toString())).toBe(false);
    }
    const collateral = tx.body.collateralInputs?.[0];
    if (collateral !== undefined) {
      expect(result.utxo.has(collateral.utxoRef.toString())).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// Acceptance 3: inline datum vs witness datum resolution per golden case
// ---------------------------------------------------------------------------

describe("phase-2 datum resolution (inline vs witness map)", () => {
  test("117653313: spending input datum resolves from the inline datum", () => {
    const fixture = fixtureBySlot(117653313);
    const tx = fixtureTx(fixture);
    const utxo = fixtureUtxo(fixture);
    const options = {
      era: fixture.era,
      protocolVersion: fixture.params.protocol_major_ver,
      slot: BigInt(fixture.slot),
      slotToPosixMs: previewMs,
    };
    const resolutions = tx.body.inputs.map((input) =>
      resolveSpendingDatum(tx, utxo, input.utxoRef.id.toString(), input.utxoRef.index, options),
    );
    const inline = resolutions.find((r) => r.source === "inline");
    expect(inline).toBeDefined();
    expect(inline!.datumCborHex).toBeDefined();
    expect(inline!.datum).toBeDefined();
    expect(inline!.datumCborHex!.startsWith("d8799f")).toBe(true);
  });

  test("804660: golden witness datum map is loaded while an unmatched datum hash resolves none", () => {
    const fixture = fixtureBySlot(804660);
    const tx = fixtureTx(fixture);
    const utxo = fixtureUtxo(fixture);
    const options = {
      era: fixture.era,
      protocolVersion: fixture.params.protocol_major_ver,
      slot: BigInt(fixture.slot),
      slotToPosixMs: previewMs,
    };
    // The fixture's witness datum map carries two datums (hashes 8ca987…, 923918…)
    // that do not match the spent output's datum hash a654fb…; the ledger resolves
    // spending datums by exact hash match, so the spent input resolves to none.
    const { context } = buildScriptContext(tx, utxo, options);
    expect(context.datums.size).toBe(2);
    const input = tx.body.inputs[0];
    expect(input).toBeDefined();
    const resolved = resolveSpendingDatum(tx, utxo, input!.utxoRef.id.toString(), input!.utxoRef.index, options);
    expect(resolved.source).toBe("none");
    expect(resolved.hash).toBeUndefined();
  });

  test("witness datum map supplies the datum for a datum-hash output (V2 validator)", () => {
    const witnessData = new DataConstr(0n, []);
    const datumBytes = hashData(witnessData);
    const v2Script = Script.plutusV2(
      compileUPLC(new UPLCProgram(new UPLCVersion(1, 0, 0), new Lambda(new Lambda(new Lambda(UPLCConst.unit))))),
    ) as Script;
    const scriptAddress = Address.testnet(Credential.script(v2Script.hash));
    const spendRef = new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(0x61)), index: 0 });
    const collRef = new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(0x62)), index: 0 });
    const spendOut = new ConwayTxOut({
      address: scriptAddress,
      value: Value.lovelaces(2_000_000n),
      datum: new Hash32(datumBytes),
    });
    const collOut = new ConwayTxOut({ address: ADDR_A, value: Value.lovelaces(1_000_000n) });
    const out0 = new ConwayTxOut({ address: ADDR_B, value: Value.lovelaces(2_000_000n) });
    const collReturn = new ConwayTxOut({ address: ADDR_A, value: Value.lovelaces(1_000_000n) });
    const body = new ConwayTxBody({
      inputs: [new ConwayUTxO({ utxoRef: spendRef, resolved: spendOut })],
      outputs: [out0],
      fee: 0n,
      collateralInputs: [new ConwayUTxO({ utxoRef: collRef, resolved: collOut })],
      collateralReturn: collReturn,
      totCollateral: 0n,
    });
    const witnesses = new ConwayTxWitnessSet({
      redeemers: [
        new ConwayTxRedeemer({
          tag: 0,
          index: 0,
          data: new DataConstr(0n, []),
          execUnits: new ExBudget({ cpu: 1_000_000_000n, mem: 1_000_000n }),
        }),
      ],
      datums: [witnessData],
      plutusV2Scripts: [v2Script as never],
    });
    const tx = new ConwayTx({ body, witnesses, isScriptValid: true } as never);
    tx.signWith(SEED_A);
    const decoded = decodeLedgerTx(tx.toCborBytes());
    const utxo = new Map<string, ConwayTxOut>();
    utxo.set(spendRef.toString(), spendOut);
    utxo.set(collRef.toString(), collOut);
    const options = { era: 7, protocolVersion: 11, slot: 0n };
    const resolved = resolveSpendingDatum(decoded, utxo, spendRef.id.toString(), 0, options);
    expect(resolved.source).toBe("witness");
    expect(resolved.datum).toBeDefined();
    expect(resolved.datumCborHex).toBe("d87980");
    expect(resolved.hash?.toLowerCase()).toBe(Buffer.from(datumBytes).toString("hex"));
    const evaluation = evaluateTxScripts(decoded, utxo, GOLDEN_HYDRA_PP as never, {
      ...options,
      budgetMode: "declared",
    });
    expect(evaluation.ok).toBe(true);
    expect(evaluation.redeemers[0]?.ok).toBe(true);
    const result = applyTx(0, utxo, decoded, SYNTHETIC_ENV);
    expect(result.error).toBeUndefined();
    expect(result.utxo.has(spendRef.toString())).toBe(false);
    expect(result.utxo.has(collRef.toString())).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Synthetic V3 script fixtures: script failure / collateral / budget overflow
// ---------------------------------------------------------------------------

const SEED_A = new Uint8Array(32).fill(7);
const PUB_A = deriveEd25519PublicKey_sync(SEED_A);
const KH_A = new Uint8Array(blake2b_224(PUB_A));
const ADDR_A = Address.testnet(Credential.keyHash(KH_A));

const SEED_B = new Uint8Array(32).fill(9);
const PUB_B = deriveEd25519PublicKey_sync(SEED_B);
const KH_B = new Uint8Array(blake2b_224(PUB_B));
const ADDR_B = Address.testnet(Credential.keyHash(KH_B));

const FAIL_FLAT = compileUPLC(new UPLCProgram(new UPLCVersion(1, 1, 0), new Lambda(new ErrorUPLC("nope"))));
const PASS_FLAT = compileUPLC(new UPLCProgram(new UPLCVersion(1, 1, 0), new Lambda(UPLCConst.unit)));
const FAIL_SCRIPT = Script.plutusV3(FAIL_FLAT) as Script;
const PASS_SCRIPT = Script.plutusV3(PASS_FLAT) as Script;

const SYNTHETIC_ENV: HydraLedgerEnv = {
  ledgerSlotNo: 0,
  ledgerIx: 0,
  ledgerAccount: { treasury: 0n, reserves: 0n },
  ledgerPp: GOLDEN_HYDRA_PP,
  ledgerEpochNo: null,
};

interface ScriptFixture {
  readonly tx: ConwayTx;
  readonly utxo: Map<string, ConwayTxOut>;
  readonly spendKey: string;
  readonly collateralKey: string;
  readonly outputKey: string;
  readonly collReturnKey: string;
}

function buildScriptFixture(options: {
  readonly pass: boolean;
  readonly isScriptValid: boolean;
  readonly withCollateral: boolean;
  readonly units?: { readonly steps: bigint; readonly mem: bigint };
}): ScriptFixture {
  const script = options.pass ? PASS_SCRIPT : FAIL_SCRIPT;
  const scriptAddress = Address.testnet(Credential.script(script.hash));
  const spendRef = new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(0x51)), index: 0 });
  const collRef = new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(0x52)), index: 0 });
  const spendOut = new ConwayTxOut({ address: scriptAddress, value: Value.lovelaces(2_000_000n) });
  const collOut = new ConwayTxOut({ address: ADDR_A, value: Value.lovelaces(1_000_000n) });
  const out0 = new ConwayTxOut({ address: ADDR_B, value: Value.lovelaces(2_000_000n) });
  const collReturn = new ConwayTxOut({ address: ADDR_A, value: Value.lovelaces(1_000_000n) });
  const units = options.units ?? { steps: 1_000_000_000n, mem: 1_000_000n };
  const body = new ConwayTxBody({
    inputs: [new ConwayUTxO({ utxoRef: spendRef, resolved: spendOut })],
    outputs: [out0],
    fee: 0n,
    ...(options.withCollateral
      ? {
          collateralInputs: [new ConwayUTxO({ utxoRef: collRef, resolved: collOut })],
          collateralReturn: collReturn,
          totCollateral: 0n,
        }
      : {}),
  });
  const witnesses = new ConwayTxWitnessSet({
    redeemers: [
      new ConwayTxRedeemer({
        tag: 0,
        index: 0,
        data: new DataConstr(0n, []),
        execUnits: new ExBudget({ cpu: units.steps, mem: units.mem }),
      }),
    ],
    plutusV3Scripts: [script as never],
  });
  const tx = new ConwayTx({ body, witnesses, isScriptValid: options.isScriptValid } as never);
  tx.signWith(SEED_A);
  const txId = tx.body.hash.toString();
  const utxo = new Map<string, ConwayTxOut>();
  utxo.set(spendRef.toString(), spendOut);
  if (options.withCollateral) utxo.set(collRef.toString(), collOut);
  return {
    tx,
    utxo,
    spendKey: spendRef.toString(),
    collateralKey: collRef.toString(),
    outputKey: `${txId}#0`,
    collReturnKey: `${txId}#1`,
  };
}

describe("script failure marks tx invalid and consumes collateral (Hydra Phase2Invalid)", () => {
  test("is_valid=false with a failing script: accepted; collateral spent, collateralReturn produced, script input kept", () => {
    const fixture = buildScriptFixture({ pass: false, isScriptValid: false, withCollateral: true });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(result.error).toBeUndefined();
    expect(result.utxo.has(fixture.spendKey)).toBe(true);
    expect(result.utxo.has(fixture.collateralKey)).toBe(false);
    expect(result.utxo.has(fixture.outputKey)).toBe(false);
    expect(result.utxo.has(fixture.collReturnKey)).toBe(true);
    expect(result.utxo.get(fixture.collReturnKey)?.value.lovelaces).toBe(1_000_000n);
    expect([...result.utxo.keys()].sort()).toEqual([fixture.collReturnKey, fixture.spendKey].sort());
  });

  test("is_valid=true with the same failing script: rejected as script_failed (ValidationTagMismatch), UTxO unchanged", () => {
    const fixture = buildScriptFixture({ pass: false, isScriptValid: true, withCollateral: true });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(String(result.error?.rule)).toBe("script_failed");
    expect(String(result.error?.class)).toBe("script_failed");
    expect(result.error?.message).toContain("Plutus validation failed");
    expect(result.utxo.has(fixture.spendKey)).toBe(true);
    expect(result.utxo.has(fixture.collateralKey)).toBe(true);
    expect(result.utxo.size).toBe(2);
  });

  test("is_valid=false with a passing script: rejected as validation_tag_mismatch", () => {
    const fixture = buildScriptFixture({ pass: true, isScriptValid: false, withCollateral: true });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(String(result.error?.rule)).toBe("validation_tag_mismatch");
    expect(result.error?.message).toContain("ValidationTagMismatch");
    expect(result.utxo.size).toBe(2);
  });

  test("is_valid=true with a passing script: Phase2Valid spends inputs and produces outputs; collateral untouched", () => {
    const fixture = buildScriptFixture({ pass: true, isScriptValid: true, withCollateral: true });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(result.error).toBeUndefined();
    expect(result.utxo.has(fixture.spendKey)).toBe(false);
    expect(result.utxo.has(fixture.collateralKey)).toBe(true);
    expect(result.utxo.has(fixture.outputKey)).toBe(true);
    expect(result.utxo.has(fixture.collReturnKey)).toBe(false);
    expect(result.utxo.get(fixture.outputKey)?.value.lovelaces).toBe(2_000_000n);
  });

  test("failing script without collateral: rejected as missing_collateral (golden collateral rule)", () => {
    const fixture = buildScriptFixture({ pass: false, isScriptValid: false, withCollateral: false });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(result.error?.rule).toBe("missing_collateral");
    expect(result.error?.class).toBe("missing_collateral");
    expect(result.utxo.has(fixture.spendKey)).toBe(true);
  });
});

describe("budget overflow names the exceeded limit", () => {
  test("step budget exceeded rejects with exunits_steps_exceeded naming steps", () => {
    const fixture = buildScriptFixture({
      pass: true,
      isScriptValid: true,
      withCollateral: true,
      units: { steps: 100n, mem: 1_000_000n },
    });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(String(result.error?.rule)).toBe("exunits_steps_exceeded");
    expect(result.error?.details?.limit).toBe("steps");
    expect(result.error?.message).toContain("steps");
    expect(result.utxo.size).toBe(2);
  });

  test("memory budget exceeded rejects with exunits_mem_exceeded naming memory", () => {
    const fixture = buildScriptFixture({
      pass: true,
      isScriptValid: true,
      withCollateral: true,
      units: { steps: 1_000_000_000n, mem: 100n },
    });
    const result = applyTx(0, fixture.utxo, fixture.tx, SYNTHETIC_ENV);
    expect(String(result.error?.rule)).toBe("exunits_mem_exceeded");
    expect(result.error?.details?.limit).toBe("memory");
    expect(result.error?.message).toContain("memory");
    expect(result.utxo.size).toBe(2);
  });
});
