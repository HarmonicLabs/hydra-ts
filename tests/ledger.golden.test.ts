/**
 * Slice 13 gate entry point — ledger golden conformance suite (applyTx vs Haskell).
 *
 * Corpus: `conformance/vectors/ledger.goldens.json` (added here; the frozen
 * slice-03 `ledger.json` stays inputs-only and its 5 hydra-tx/golden Conway
 * samples are ported into this result-vector file as unresolved-input cases).
 *
 * Expected results are derived from the pinned Haskell rules, never from the
 * implementation under test (`src/ledger/applyTx.ts`):
 *  - `hydra-node/src/Hydra/Ledger/Cardano.hs` `applyTx`: cardano-ledger Conway
 *    `applyTxWithFullValidation` then Hydra post checks (reused TxIn output
 *    names, unrepresentable Byron outputs) and `withoutTxInputs <> produced`.
 *  - `hydra-tx/src/Hydra/Tx/IsTx.hs` `utxoFromTx`/`withoutTxInputs`:
 *    Phase2Valid -> spend body inputs, produce body outputs;
 *    Phase2Invalid -> spend collateral inputs, produce only `collOuts`
 *    (collateral return at index `outputs.length`).
 *  - cardano-ledger Conway UTXO/UTXOW (min-UTxO `coinsPerUTxOByte*(160+size)`,
 *    `OutsideValidityIntervalUTxO`, `BadInputsUTxO`, `MissingVKeyWitnessesUTXOW`,
 *    `InvalidWitsUTXOW`, `BabbageOutputTooSmallUTxO`, `ConwayTxRefScriptsSizeTooBig`,
 *    `ValidationTagMismatch`), plus certificate deposit balance from
 *    `stakeAddressDeposit` / `drepDeposit`.
 *
 * Generator: run with `LEDGER_GOLDEN_UPDATE=1 bun test tests/ledger.golden.test.ts`.
 * It computes each expected resulting UTxO structurally from the same rules and
 * writes the vector file (sorted keys, 2-space indent, trailing newline). Normal
 * runs only read the frozen JSON and compare TS applyTx against it.
 *
 * Independent oracle: phase-1 outcomes were cross-checked against gerolamo
 * `consensus/rules/txRules.ts` `evaluateTxRules` (mempool-phase Conway rules);
 * see `docs/ledger-parity.md` for the command + result and accepted divergences.
 */
import { describe, expect, test } from "bun:test";
import { CborPositiveRational } from "@harmoniclabs/cbor";
import {
  Address,
  ByronAddress,
  CertificateType,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxRedeemer,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  Script,
  Signature,
  TxOutRef,
  Value,
  VKeyWitness,
  certificateFromCertificateLike,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";
import { DataConstr } from "@harmoniclabs/plutus-data";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import { ErrorUPLC, Lambda, UPLCConst, UPLCProgram, UPLCVersion, compileUPLC } from "@harmoniclabs/uplc";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { applyTx, decodeLedgerTx, type LedgerTx } from "../src/ledger/applyTx";
import { loadHydraCostModelGenesisFile, type HydraLedgerEnv } from "../src/ledger/params";

const ROOT = join(import.meta.dir, "..");
const VECTOR_PATH = join(ROOT, "conformance", "vectors", "ledger.goldens.json");
const LEDGER_PATH = join(ROOT, "conformance", "vectors", "ledger.json");
const SOURCE_COMMIT = "343292628ec5f2b0c4306e108378cc46b906b525";
const UPDATE = process.env.LEDGER_GOLDEN_UPDATE === "1";

const V3_COST_MODEL = loadHydraCostModelGenesisFile(join(ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json"));
const zeroRational = (): CborPositiveRational => new CborPositiveRational(0, 1);

/** Hydra L2 golden params (slice 10): all fee inputs zeroed, utxoCostPerByte 0. */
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
  costModels: V3_COST_MODEL,
  maxValueSize: 5000,
  collateralPercentage: 150,
  maxCollateralInputs: 3,
  drepDeposit: 500_000_000,
  protocolVersion: { major: 11, minor: 0 },
  maxTxExecutionUnits: { memory: 14_000_000, steps: 10_000_000_000 },
} as unknown as ProtocolParameters;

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

function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function bytesOfHex(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

interface UtxoEntry {
  readonly key: string;
  readonly outCborHex: string;
}

interface VectorExpect {
  readonly accepted: boolean;
  readonly errorRule: string | null;
  readonly errorMessageContains?: string;
  readonly missingCount?: number;
  readonly errorDetails?: Readonly<Record<string, string>>;
  /** Only present for accepted results; rejections leave the UTxO unchanged. */
  readonly resultUtxo?: readonly UtxoEntry[];
}

interface VectorCase {
  readonly name: string;
  readonly class: string;
  readonly description: string;
  readonly slot: number;
  readonly ppOverrides: Readonly<Record<string, number>>;
  readonly txId: string;
  readonly txBytes: number;
  readonly txCborHex: string;
  readonly utxo: readonly UtxoEntry[];
  readonly expect: VectorExpect;
}

interface VectorDoc {
  readonly class: string;
  readonly schema: string;
  readonly upstream_commit: string;
  readonly method: string;
  readonly generator: string;
  readonly sources: readonly string[];
  readonly cases: readonly VectorCase[];
}

interface ResolvedInput {
  readonly ref: TxOutRef;
  readonly out: ConwayTxOut;
}

interface FixtureOptions {
  readonly inputs: readonly ResolvedInput[];
  readonly outputs: readonly ConwayTxOut[];
  readonly fee?: bigint;
  readonly ttl?: bigint;
  readonly validityIntervalStart?: bigint;
  readonly collateral?: readonly ResolvedInput[];
  readonly collateralReturn?: ConwayTxOut;
  readonly totCollateral?: bigint;
  readonly refInputs?: readonly ResolvedInput[];
  readonly certs?: readonly ReturnType<typeof certificateFromCertificateLike>[];
  readonly mint?: Value;
  readonly witnesses?: ConwayTxWitnessSet;
  readonly isScriptValid?: boolean;
  readonly signers?: readonly Uint8Array[];
  readonly occupied?: readonly ResolvedInput[];
  readonly corruptSignature?: boolean;
}

interface BuiltFixture {
  readonly tx: ConwayTx;
  readonly body: ConwayTxBody;
  readonly utxo: Map<string, ConwayTxOut>;
}

function buildFixture(options: FixtureOptions): BuiltFixture {
  const collateralInputs = options.collateral?.map(conwayUtxo);
  const refInputs = options.refInputs?.map(conwayUtxo);
  const body = new ConwayTxBody({
    inputs: options.inputs.map(conwayUtxo) as [ConwayUTxO, ...ConwayUTxO[]],
    outputs: [...options.outputs],
    fee: options.fee ?? 0n,
    ...(options.ttl === undefined ? {} : { ttl: options.ttl }),
    ...(options.validityIntervalStart === undefined ? {} : { validityIntervalStart: options.validityIntervalStart }),
    ...(collateralInputs === undefined ? {} : { collateralInputs }),
    ...(options.collateralReturn === undefined ? {} : { collateralReturn: options.collateralReturn }),
    ...(options.totCollateral === undefined ? {} : { totCollateral: options.totCollateral }),
    ...(refInputs === undefined ? {} : { refInputs }),
    ...(options.certs === undefined ? {} : { certs: [...options.certs] }),
    ...(options.mint === undefined ? {} : { mint: options.mint }),
  });
  const initialWitnesses = options.witnesses ?? new ConwayTxWitnessSet({});
  let tx = new ConwayTx({
    body,
    witnesses: initialWitnesses,
    ...(options.isScriptValid === false ? { isScriptValid: false } : {}),
  } as never);
  const signers = options.signers ?? [SEED_A];
  for (const seed of signers) tx.signWith(seed);
  if (options.corruptSignature === true) {
    const witness = tx.witnesses.vkeyWitnesses?.[0];
    if (witness === undefined) throw new Error("corruptSignature fixture has no vkey witness");
    const bad = Uint8Array.from(witness.signature.toBuffer());
    bad[0] = (bad[0] ?? 0) ^ 0x01;
    const witnesses = new ConwayTxWitnessSet({
      vkeyWitnesses: [new VKeyWitness({ vkey: witness.vkey, signature: new Signature(bad) })],
    });
    tx = new ConwayTx({
      body,
      witnesses,
      ...(options.isScriptValid === false ? { isScriptValid: false } : {}),
    } as never);
  }
  const utxo = new Map<string, ConwayTxOut>();
  for (const input of options.inputs) utxo.set(input.ref.toString(), input.out);
  for (const collateral of options.collateral ?? []) utxo.set(collateral.ref.toString(), collateral.out);
  for (const refInput of options.refInputs ?? []) utxo.set(refInput.ref.toString(), refInput.out);
  for (const occupied of options.occupied ?? []) utxo.set(occupied.ref.toString(), occupied.out);
  return { tx, body, utxo };
}

function encodeUtxo(map: ReadonlyMap<string, ConwayTxOut>): UtxoEntry[] {
  return [...map.entries()]
    .map(([key, out]) => ({ key, outCborHex: hexOf(out.toCborBytes()) }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/**
 * Expected result from the Haskell rules: `Hydra.Ledger.Cardano.applyTx` returns
 * the input set unchanged on Left; `Hydra.Tx.IsTx.utxoFromTx`/`withoutTxInputs`
 * define the Phase2Valid (spend inputs, produce outputs) and Phase2Invalid
 * (spend collateral, produce only collateral return at index outputs.length) deltas.
 */
function deriveResultUtxo(
  body: ConwayTxBody,
  input: ReadonlyMap<string, ConwayTxOut>,
  mode: "valid" | "phase2invalid" | "rejected",
): UtxoEntry[] {
  if (mode === "rejected") return encodeUtxo(input);
  const txId = body.hash.toString();
  const next = new Map(input);
  if (mode === "valid") {
    for (const inputRef of body.inputs) next.delete(inputRef.utxoRef.toString());
    for (let index = 0; index < body.outputs.length; index += 1) {
      const output = body.outputs[index];
      if (output !== undefined) next.set(`${txId}#${index}`, output);
    }
  } else {
    for (const collateral of body.collateralInputs ?? []) next.delete(collateral.utxoRef.toString());
    if (body.collateralReturn !== undefined) next.set(`${txId}#${body.outputs.length}`, body.collateralReturn);
  }
  return encodeUtxo(next);
}

function caseFrom(
  fixture: BuiltFixture,
  fields: {
    readonly name: string;
    readonly class: string;
    readonly description: string;
    readonly mode: "valid" | "phase2invalid" | "rejected";
    readonly slot?: number;
    readonly ppOverrides?: Readonly<Record<string, number>>;
    readonly errorRule?: string;
    readonly errorMessageContains?: string;
    readonly errorDetails?: Readonly<Record<string, string>>;
    readonly missingCount?: number;
  },
  extraUtxo?: ReadonlyMap<string, ConwayTxOut>,
): VectorCase {
  const utxoMap = new Map(fixture.utxo);
  for (const [key, value] of extraUtxo ?? []) utxoMap.set(key, value);
  const txBytes = fixture.tx.toCborBytes();
  const txId = fixture.body.hash.toString();
  const accepted = fields.mode !== "rejected";
  const expect: VectorExpect = {
    accepted,
    errorRule: accepted ? null : fields.errorRule ?? null,
    ...(fields.errorMessageContains === undefined ? {} : { errorMessageContains: fields.errorMessageContains }),
    ...(fields.missingCount === undefined ? {} : { missingCount: fields.missingCount }),
    ...(fields.errorDetails === undefined ? {} : { errorDetails: fields.errorDetails }),
    ...(accepted ? { resultUtxo: deriveResultUtxo(fixture.body, utxoMap, fields.mode) } : {}),
  };
  return {
    name: fields.name,
    class: fields.class,
    description: fields.description,
    slot: fields.slot ?? 0,
    ppOverrides: fields.ppOverrides ?? {},
    txId,
    txBytes: txBytes.length,
    txCborHex: hexOf(txBytes),
    utxo: encodeUtxo(utxoMap),
    expect,
  };
}

// ---------------------------------------------------------------------------
// Script fixtures (Hydra dummy validator analog: always-pass / always-fail)
// ---------------------------------------------------------------------------
const FAIL_FLAT = compileUPLC(new UPLCProgram(new UPLCVersion(1, 1, 0), new Lambda(new ErrorUPLC("nope"))));
const PASS_FLAT = compileUPLC(new UPLCProgram(new UPLCVersion(1, 1, 0), new Lambda(UPLCConst.unit)));
const FAIL_SCRIPT = Script.plutusV3(FAIL_FLAT) as Script;
const PASS_SCRIPT = Script.plutusV3(PASS_FLAT) as Script;

function buildScriptFixture(options: {
  readonly pass: boolean;
  readonly isScriptValid: boolean;
  readonly withCollateral: boolean;
}): BuiltFixture {
  const script = options.pass ? PASS_SCRIPT : FAIL_SCRIPT;
  const scriptAddress = Address.testnet(Credential.script(script.hash));
  const spendRef = refOf(0x51);
  const collRef = refOf(0x52);
  const spendOut = new ConwayTxOut({ address: scriptAddress, value: Value.lovelaces(2_000_000n) });
  const collOut = new ConwayTxOut({ address: ADDR_A, value: Value.lovelaces(1_000_000n) });
  const out0 = new ConwayTxOut({ address: ADDR_B, value: Value.lovelaces(2_000_000n) });
  const collReturn = new ConwayTxOut({ address: ADDR_A, value: Value.lovelaces(1_000_000n) });
  const witnesses = new ConwayTxWitnessSet({
    redeemers: [
      new ConwayTxRedeemer({
        tag: 0,
        index: 0,
        data: new DataConstr(0n, []),
        execUnits: new ExBudget({ cpu: 1_000_000_000n, mem: 1_000_000n }),
      }),
    ],
    plutusV3Scripts: [script as never],
  });
  return buildFixture({
    inputs: [{ ref: spendRef, out: spendOut }],
    outputs: [out0],
    fee: 0n,
    ...(options.withCollateral
      ? {
          collateral: [{ ref: collRef, out: collOut }],
          collateralReturn: collReturn,
          totCollateral: 0n,
        }
      : {}),
    witnesses,
    isScriptValid: options.isScriptValid,
  });
}

function minUtxoFixedPoint(address: Address, coinsPerUtxoByte: bigint): { lovelace: bigint; out: ConwayTxOut } {
  let candidate = coinsPerUtxoByte * 160n;
  for (let i = 0; i < 16; i += 1) {
    const out = new ConwayTxOut({ address, value: Value.lovelaces(candidate) });
    const min = coinsPerUtxoByte * BigInt(160 + out.toCborBytes().length);
    if (min === candidate) return { lovelace: candidate, out };
    candidate = min;
  }
  throw new Error("min-UTxO fixed point did not converge");
}

function buildLedgerCases(): VectorCase[] {
  const cases: VectorCase[] = [];
  const push = (c: VectorCase): void => {
    cases.push(c);
  };

  // --- open-head txs --------------------------------------------------------
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x41), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
    });
    push(
      caseFrom(fx, {
        name: "payment-valid",
        class: "open-head",
        description: "single fee-0 payment on an open Head: spend input, produce output",
        mode: "valid",
      }),
    );
  }
  {
    // Chained L2 payment: tx1 output name is the input of tx2.
    const tx1 = buildFixture({
      inputs: [{ ref: refOf(0xc1), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
    });
    const tx1Id = tx1.body.hash.toString();
    const tx1Out = txOut(ADDR_B, lovelace(2_000_000n));
    const inputRef = new TxOutRef({ id: new Hash32(bytesOfHex(tx1Id)), index: 0 });
    const fx = buildFixture({
      inputs: [{ ref: inputRef, out: tx1Out }],
      outputs: [txOut(ADDR_A, lovelace(2_000_000n))],
      signers: [SEED_B],
    });
    push(
      caseFrom(fx, {
        name: "payment-chained-spend",
        class: "open-head",
        description: "second payment spends the output produced by a prior L2 tx (B witnesses)",
        mode: "valid",
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x42), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      ttl: 10n,
    });
    push(
      caseFrom(fx, {
        name: "ttl-boundary-valid",
        class: "open-head",
        description: "slot 9 with ttl 10 is inside the exclusive upper bound",
        mode: "valid",
        slot: 9,
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x43), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      ttl: 10n,
    });
    push(
      caseFrom(fx, {
        name: "ttl-boundary-expired",
        class: "open-head",
        description: "slot 10 with ttl 10 is outside the interval (upper bound exclusive)",
        mode: "rejected",
        slot: 10,
        errorRule: "validity_expired",
        errorMessageContains: "OutsideValidityIntervalUTxO",
        errorDetails: { ttl: "10", slot: "10" },
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x44), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      validityIntervalStart: 20n,
    });
    push(
      caseFrom(fx, {
        name: "validity-start-not-yet-valid",
        class: "open-head",
        description: "slot 19 before validityIntervalStart 20",
        mode: "rejected",
        slot: 19,
        errorRule: "validity_not_yet_valid",
        errorMessageContains: "not yet valid",
        errorDetails: { start: "20", slot: "19" },
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x45), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      signers: [],
    });
    push(
      caseFrom(fx, {
        name: "missing-vkey-witness",
        class: "open-head",
        description: "unwitnessed payment is rejected naming the missing vkey witness",
        mode: "rejected",
        errorRule: "missing_witness",
        errorMessageContains: "MissingVKeyWitnessesUTXOW",
        missingCount: 1,
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x46), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      corruptSignature: true,
    });
    push(
      caseFrom(fx, {
        name: "invalid-vkey-signature",
        class: "open-head",
        description: "corrupted Ed25519 signature fails witness validation",
        mode: "rejected",
        errorRule: "invalid_witness_signature",
        errorMessageContains: "InvalidWitsUTXOW",
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x47), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(1_000_000n))],
    });
    push(
      caseFrom(fx, {
        name: "unbalanced-value",
        class: "open-head",
        description: "consumed 2 ADA vs produced 1 ADA violates value conservation",
        mode: "rejected",
        errorRule: "unbalanced_value",
        errorMessageContains: "value not conserved",
      }),
    );
  }
  {
    const byron = ByronAddress.fromPublicKey(new Uint8Array(64).fill(1));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x48), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(byron, lovelace(2_000_000n))],
    });
    push(
      caseFrom(fx, {
        name: "byron-output-unrepresentable",
        class: "open-head",
        description: "Hydra.Ledger.Cardano.applyTx rejects a Byron output after ledger rules pass",
        mode: "rejected",
        errorRule: "unrepresentable_output",
        errorMessageContains: "cannot be represented on chain",
      }),
    );
  }

  // --- decommit / decrement shapes ------------------------------------------
  {
    const fx = buildFixture({
      inputs: [
        { ref: refOf(0xd1), out: txOut(ADDR_A, lovelace(2_000_000n)) },
        { ref: refOf(0xd2), out: txOut(ADDR_A, lovelace(2_000_000n)) },
      ],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n)), txOut(ADDR_A, lovelace(2_000_000n))],
    });
    push(
      caseFrom(fx, {
        name: "decommit-multi-output-payout",
        class: "decommit/decrement",
        description: "decommit-shaped payout: two inputs spent, outputs paid to two L2 addresses",
        mode: "valid",
      }),
    );
  }
  {
    const policyScript = Script.native({ type: "sig", keyHash: hexOf(KH_A) });
    const policy = policyScript.hash.toString();
    const assetName = new Uint8Array([1]);
    const inputValue = Value.add(Value.lovelaces(10_000_000n), Value.singleAsset(policy, assetName, 100n));
    const outputValue = Value.add(Value.lovelaces(10_000_000n), Value.singleAsset(policy, assetName, 70n));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xd3), out: txOut(ADDR_A, inputValue) }],
      outputs: [txOut(ADDR_B, outputValue)],
      mint: Value.singleAsset(policy, assetName, -30n),
      witnesses: new ConwayTxWitnessSet({ nativeScripts: [policyScript as never] }),
    });
    push(
      caseFrom(fx, {
        name: "decrement-asset-burn",
        class: "decommit/decrement",
        description: "decrement-shaped burn: native-script policy burns 30 units, conserved at 70",
        mode: "valid",
      }),
    );
  }

  // --- deposits ------------------------------------------------------------
  {
    const cert = certificateFromCertificateLike({
      certType: CertificateType.RegistrationDeposit,
      stakeCredential: Credential.keyHash(KH_A),
      deposit: 2_000_000n,
    } as never);
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xe1), out: txOut(ADDR_A, lovelace(5_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(3_000_000n))],
      certs: [cert],
    });
    push(
      caseFrom(fx, {
        name: "stake-registration-deposit-valid",
        class: "deposits",
        description: "RegistrationDeposit certificate moves stakeAddressDeposit (2 ADA) into produced",
        mode: "valid",
      }),
    );
  }
  {
    const cert = certificateFromCertificateLike({
      certType: CertificateType.RegistrationDeposit,
      stakeCredential: Credential.keyHash(KH_A),
      deposit: 2_000_000n,
    } as never);
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xe2), out: txOut(ADDR_A, lovelace(5_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(5_000_000n))],
      certs: [cert],
    });
    push(
      caseFrom(fx, {
        name: "stake-registration-deposit-unbalanced",
        class: "deposits",
        description: "same registration cert without the 2 ADA deposit removed from the output",
        mode: "rejected",
        errorRule: "unbalanced_value",
        errorMessageContains: "value not conserved",
      }),
    );
  }
  {
    const cert = certificateFromCertificateLike({
      certType: CertificateType.RegistrationDrep,
      drepCredential: Credential.keyHash(KH_A),
      coin: 500_000_000n,
    } as never);
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xe3), out: txOut(ADDR_A, lovelace(501_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(1_000_000n))],
      certs: [cert],
    });
    push(
      caseFrom(fx, {
        name: "drep-registration-deposit-valid",
        class: "deposits",
        description: "RegistrationDrep certificate moves drepDeposit (500 ADA) into produced",
        mode: "valid",
      }),
    );
  }
  {
    const fx0 = buildFixture({
      inputs: [{ ref: refOf(0xe4), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
    });
    const producedKey = `${fx0.body.hash.toString()}#0`;
    const occupant = txOut(ADDR_B, lovelace(1n));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xe4), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      occupied: [{ ref: new TxOutRef({ id: new Hash32(bytesOfHex(fx0.body.hash.toString())), index: 0 }), out: occupant }],
    });
    // Same body -> same producedKey; sanity check the occupant key matches.
    if (!fx.utxo.has(producedKey)) throw new Error("deposit reused-name fixture key mismatch");
    push(
      caseFrom(fx, {
        name: "reused-output-name",
        class: "deposits",
        description: "Hydra post-check rejects an output under a TxIn name already in the set (deposit claim)",
        mode: "rejected",
        errorRule: "reused_output_name",
        errorMessageContains: "transaction produces outputs under names already in the UTxO set",
      }),
    );
  }

  // --- script txs (valid) ---------------------------------------------------
  {
    const fx = buildScriptFixture({ pass: true, isScriptValid: true, withCollateral: true });
    push(
      caseFrom(fx, {
        name: "pass-isvalid-true",
        class: "script-valid",
        description: "passing Plutus V3 dummy, is_valid=true: Phase2Valid spends input, produces output",
        mode: "valid",
      }),
    );
  }
  {
    const fx = buildScriptFixture({ pass: false, isScriptValid: false, withCollateral: true });
    push(
      caseFrom(fx, {
        name: "fail-isvalid-false-phase2invalid",
        class: "script-valid",
        description: "failing Plutus V3 dummy, is_valid=false: Phase2Invalid spends collateral, produces only collateralReturn",
        mode: "phase2invalid",
      }),
    );
  }

  // --- script txs (invalid) -------------------------------------------------
  {
    const fx = buildScriptFixture({ pass: false, isScriptValid: true, withCollateral: true });
    push(
      caseFrom(fx, {
        name: "fail-isvalid-true-validation-tag-mismatch",
        class: "script-invalid",
        description: "failing Plutus V3 dummy with is_valid=true is rejected as ValidationTagMismatch",
        mode: "rejected",
        errorRule: "script_failed",
        errorMessageContains: "Plutus validation failed",
      }),
    );
  }
  {
    const fx = buildScriptFixture({ pass: true, isScriptValid: false, withCollateral: true });
    push(
      caseFrom(fx, {
        name: "pass-isvalid-false-validation-tag-mismatch",
        class: "script-invalid",
        description: "passing Plutus V3 dummy declared is_valid=false: PassedUnexpectedly",
        mode: "rejected",
        errorRule: "validation_tag_mismatch",
        errorMessageContains: "ValidationTagMismatch",
      }),
    );
  }
  {
    const fx = buildScriptFixture({ pass: false, isScriptValid: false, withCollateral: false });
    push(
      caseFrom(fx, {
        name: "missing-collateral",
        class: "script-invalid",
        description: "Plutus script without collateral inputs fails the collateral rule",
        mode: "rejected",
        errorRule: "missing_collateral",
        errorMessageContains: "collateral inputs",
      }),
    );
  }

  // --- min-UTxO boundary ----------------------------------------------------
  {
    const coinsPerUtxoByte = 4310n;
    const fixed = minUtxoFixedPoint(ADDR_B, coinsPerUtxoByte);
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xf1), out: txOut(ADDR_A, lovelace(fixed.lovelace)) }],
      outputs: [fixed.out],
    });
    push(
      caseFrom(fx, {
        name: "at-min-utxo-accepted",
        class: "min-utxo-boundary",
        description: "output at coinsPerUTxOByte*(160+size) exactly passes with utxoCostPerByte=4310",
        mode: "valid",
        ppOverrides: { utxoCostPerByte: Number(coinsPerUtxoByte) },
      }),
    );
  }
  {
    const coinsPerUtxoByte = 4310n;
    const fixed = minUtxoFixedPoint(ADDR_B, coinsPerUtxoByte);
    const belowLovelace = fixed.lovelace - 1n;
    const belowOut = new ConwayTxOut({ address: ADDR_B, value: Value.lovelaces(belowLovelace) });
    const minForBelow = coinsPerUtxoByte * BigInt(160 + belowOut.toCborBytes().length);
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xf2), out: txOut(ADDR_A, lovelace(fixed.lovelace)) }],
      outputs: [belowOut],
    });
    push(
      caseFrom(fx, {
        name: "below-min-utxo-rejected",
        class: "min-utxo-boundary",
        description: "one lovelace under the min-UTxO boundary fails BabbageOutputTooSmallUTxO",
        mode: "rejected",
        ppOverrides: { utxoCostPerByte: Number(coinsPerUtxoByte) },
        errorRule: "min_utxo_violation",
        errorMessageContains: "BabbageOutputTooSmallUTxO",
        errorDetails: { min: minForBelow.toString() },
      }),
    );
  }
  {
    const fx = buildFixture({
      inputs: [{ ref: refOf(0xf3), out: txOut(ADDR_A, lovelace(1n)) }],
      outputs: [txOut(ADDR_B, lovelace(1n))],
    });
    push(
      caseFrom(fx, {
        name: "hydra-zero-cost-1-lovelace",
        class: "min-utxo-boundary",
        description: "Hydra L2 zeroed utxoCostPerByte disables min-UTxO: 1 lovelace output accepted",
        mode: "valid",
      }),
    );
  }

  // --- ref scripts ----------------------------------------------------------
  {
    const script = Script.native({ type: "sig", keyHash: hexOf(KH_A) });
    const scriptAddress = Address.testnet(Credential.script(script.hash));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x91), out: txOut(scriptAddress, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      refInputs: [{ ref: refOf(0x92), out: txOut(ADDR_A, lovelace(2_000_000n), script) }],
    });
    push(
      caseFrom(fx, {
        name: "native-ref-script-satisfies-spend",
        class: "ref-scripts",
        description: "native sig script carried on a reference input satisfies the spend; ref input stays unspent",
        mode: "valid",
      }),
    );
  }
  {
    const script = Script.native({ type: "sig", keyHash: hexOf(KH_A) });
    const scriptAddress = Address.testnet(Credential.script(script.hash));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x93), out: txOut(scriptAddress, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
    });
    push(
      caseFrom(fx, {
        name: "native-script-missing-witness",
        class: "ref-scripts",
        description: "script-locked spend without the native script witness or reference script",
        mode: "rejected",
        errorRule: "missing_script_witness",
        errorMessageContains: "MissingScriptWitnessesUTXOW",
      }),
    );
  }
  {
    const script = Script.native({ type: "sig", keyHash: hexOf(KH_B) });
    const scriptAddress = Address.testnet(Credential.script(script.hash));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x94), out: txOut(scriptAddress, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      refInputs: [{ ref: refOf(0x95), out: txOut(ADDR_A, lovelace(2_000_000n), script) }],
    });
    push(
      caseFrom(fx, {
        name: "native-ref-script-unsatisfied",
        class: "ref-scripts",
        description: "reference native script requires B's signature, only A signed",
        mode: "rejected",
        errorRule: "native_script_failed",
        errorMessageContains: "ScriptWitnessNotValidatingUTXOW",
      }),
    );
  }
  {
    const giant = Script.plutusV3(new Uint8Array(204_801).fill(9));
    const fx = buildFixture({
      inputs: [{ ref: refOf(0x96), out: txOut(ADDR_A, lovelace(2_000_000n)) }],
      outputs: [txOut(ADDR_B, lovelace(2_000_000n))],
      refInputs: [{ ref: refOf(0x97), out: txOut(ADDR_B, lovelace(2_000_000n), giant) }],
    });
    push(
      caseFrom(fx, {
        name: "ref-script-over-200kb-limit",
        class: "ref-scripts",
        description: "reference script bytes above 200 KiB fail ConwayTxRefScriptsSizeTooBig",
        mode: "rejected",
        errorRule: "reference_script_too_big",
        errorMessageContains: "ConwayTxRefScriptsSizeTooBig",
        errorDetails: { max: "204800" },
      }),
    );
  }

  // --- ported hydra-tx/golden samples (inputs-only ledger.json) --------------
  const ledgerDoc = JSON.parse(readFileSync(LEDGER_PATH, "utf8")) as {
    readonly samples: ReadonlyArray<{ readonly txId: string; readonly cborHex: string; readonly cborBytes: number }>;
  };
  ledgerDoc.samples.forEach((sample, index) => {
    const tx = decodeLedgerTx(sample.cborHex);
    const touched = [
      ...tx.body.inputs.map((input) => input.utxoRef.toString()),
      ...(tx.body.collateralInputs ?? []).map((input) => input.utxoRef.toString()),
      ...(tx.body.refInputs ?? []).map((input) => input.utxoRef.toString()),
    ];
    const missing = new Set(touched).size;
    const utxoMap = new Map<string, ConwayTxOut>();
    push({
      name: `hydra-tx-golden-sample-${index + 1}`,
      class: "hydra-tx-golden",
      description: "ported hydra-tx/golden ReasonablySized Conway tx applied to the empty UTxO",
      slot: 0,
      ppOverrides: {},
      txId: sample.txId,
      txBytes: sample.cborBytes,
      txCborHex: sample.cborHex,
      utxo: [],
      expect: {
        accepted: false,
        errorRule: "unknown_input",
        errorMessageContains: "BadInputsUTxO",
        missingCount: missing,
        resultUtxo: encodeUtxo(utxoMap),
      },
    });
  });

  const unique = new Set(cases.map((c) => c.name));
  if (unique.size !== cases.length) throw new Error("duplicate ledger golden case name");
  return cases.map((c) => ({ ...c, utxo: [...c.utxo].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)) }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeysDeep((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

function ledgerDoc(): VectorDoc {
  return {
    class: "ledger-goldens",
    schema: "hydra-ts/ledger-goldens/1",
    upstream_commit: SOURCE_COMMIT,
    method:
      "derived from pinned Haskell rules (Hydra.Ledger.Cardano.applyTx, Hydra.Tx.IsTx applyTxTo/utxoFromTx, cardano-ledger Conway UTXO/UTXOW) and cross-checked with gerolamo evaluateTxRules; not generated by running src/ledger/applyTx.ts",
    generator: "LEDGER_GOLDEN_UPDATE=1 bun test tests/ledger.golden.test.ts",
    sources: [
      "hydra-node/src/Hydra/Ledger/Cardano.hs",
      "hydra-tx/src/Hydra/Tx/IsTx.hs",
      "hydra-node/test/Hydra/Ledger/CardanoSpec.hs",
      "hydra-tx/golden/ReasonablySized (Tx ConwayEra).json",
      "gerolamo/src/consensus/rules/txRules.ts (independent oracle)",
    ],
    cases: buildLedgerCases(),
  };
}

if (UPDATE) {
  const doc = ledgerDoc();
  const text = `${JSON.stringify(sortKeysDeep(doc), null, 2)}\n`;
  writeFileSync(VECTOR_PATH, text, "utf8");
  console.log(`event=ledger_golden_update cases=${doc.cases.length} bytes=${Buffer.byteLength(text)} ok=true`);
}

const DOC = JSON.parse(readFileSync(VECTOR_PATH, "utf8")) as VectorDoc;

function decodeUtxoEntries(entries: readonly UtxoEntry[]): Map<string, ConwayTxOut> {
  const out = new Map<string, ConwayTxOut>();
  for (const entry of entries) out.set(entry.key, ConwayTxOut.fromCbor(bytesOfHex(entry.outCborHex)));
  return out;
}

function canonicalOutHex(out: ConwayTxOut): string {
  return hexOf(out.toCborBytes());
}

function canonicalEntries(map: ReadonlyMap<string, ConwayTxOut>): UtxoEntry[] {
  return [...map.entries()]
    .map(([key, out]) => ({ key, outCborHex: canonicalOutHex(out) }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

function expectedEntries(entries: readonly UtxoEntry[]): UtxoEntry[] {
  return entries
    .map((entry) => ({ key: entry.key, outCborHex: canonicalOutHex(ConwayTxOut.fromCbor(bytesOfHex(entry.outCborHex))) }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

function envForCase(c: VectorCase): HydraLedgerEnv {
  return {
    ledgerSlotNo: 0,
    ledgerIx: 0,
    ledgerAccount: { treasury: 0n, reserves: 0n },
    ledgerPp: {
      ...(GOLDEN_HYDRA_PP as unknown as Record<string, unknown>),
      ...c.ppOverrides,
    } as unknown as ProtocolParameters,
    ledgerEpochNo: null,
  };
}

function detailString(value: unknown): string {
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "object" && value !== null && typeof (value as { toString?: () => string }).toString === "function") {
    return value.toString();
  }
  return String(value);
}

describe("ledger golden vectors (conformance/vectors/ledger.goldens.json)", () => {
  test("vector document metadata pins the upstream commit and test classes", () => {
    expect(DOC.upstream_commit).toBe(SOURCE_COMMIT);
    expect(DOC.schema).toBe("hydra-ts/ledger-goldens/1");
    expect(DOC.cases.length).toBeGreaterThanOrEqual(20);
    const classes = new Set(DOC.cases.map((c) => c.class));
    for (const required of [
      "open-head",
      "decommit/decrement",
      "deposits",
      "script-valid",
      "script-invalid",
      "min-utxo-boundary",
      "ref-scripts",
      "hydra-tx-golden",
    ]) {
      expect(classes.has(required)).toBe(true);
    }
  });

  for (const c of DOC.cases) {
    test(`${c.class}/${c.name}`, () => {
      const tx: LedgerTx = decodeLedgerTx(c.txCborHex);
      expect(tx.txId).toBe(c.txId);
      expect(tx.txSize).toBe(c.txBytes);
      const utxo = decodeUtxoEntries(c.utxo);
      expect([...utxo.keys()].sort()).toEqual(c.utxo.map((entry) => entry.key).sort());

      const result = applyTx(c.slot, utxo, tx, envForCase(c));
      if (c.expect.accepted) {
        expect(result.error).toBeUndefined();
        const actual = canonicalEntries(result.utxo);
        expect(actual).toEqual(expectedEntries(c.expect.resultUtxo ?? []));
      } else {
        expect(result.error).toBeDefined();
        const expectedRule = c.expect.errorRule;
        expect(expectedRule).not.toBeNull();
        expect(String(result.error?.rule)).toBe(expectedRule as string);
        expect(String(result.error?.class)).toBe(expectedRule as string);
        if (c.expect.errorMessageContains !== undefined) {
          expect(result.error?.message).toContain(c.expect.errorMessageContains);
        }
        if (c.expect.missingCount !== undefined) {
          expect(result.error?.details?.missingCount).toBe(c.expect.missingCount);
        }
        for (const [key, expected] of Object.entries(c.expect.errorDetails ?? {})) {
          const details = result.error?.details as Record<string, unknown> | undefined;
          expect(details, `error details for ${key}`).toBeDefined();
          expect(detailString(details?.[key])).toBe(expected);
        }
        // Left result: the input UTxO is returned unchanged (empty delta).
        expect(canonicalEntries(result.utxo)).toEqual(expectedEntries(c.utxo));
      }
    });
  }
});
