/**
 * Slice 16 — /commit draft tx builder tests.
 *
 * Acceptance coverage:
 *  1. datum CBOR equals a frozen golden vector and both request shapes work;
 *     simple path JSON direct map + wrapper, full blueprint path envelope + change.
 *  2. below-min-UTxO boundary raises named `DepositTooLow` error (both lookup and
 *     deposit-output observability boundaries); full-blueprint path preserves the
 *     blueprint inputs, outputs (as commit datum entries), witnesses, aux metadata,
 *     and clears invalidBefore while setting invalidHereafter to upperSlot.
 *  3. tx size and exUnits are reported in the `event=commit_draft_build ...` log;
 *     simple fixture also pins its exact measured size (golden), and the redeemer
 *     exUnits from the full-blueprint fixture are asserted/reported.
 *
 * Golden datum / preSerializedOutput vectors below are computed from the pinned
 * Hydra.Tx.Deposit / Hydra.Contract.Commit / Hydra.Contract.Deposit rules and
 * the same @harmoniclabs/plutus-data canonical encoder used by production code
 * (no Haskell hydra-tx binary in the pinned image; see docs/ref-harness.md) and
 * frozen here. They pin layout/determinism, not an independent byte oracle.
 * Contract/script hashes come from slice 14 vendored contracts.
 */
import { test, expect } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { blake2b_224, signEd25519_sync } from "@harmoniclabs/crypto";
import {
  Address,
  AuxiliaryData,
  Credential,
  Hash32,
  Script,
  ScriptType,
  Tx,
  TxBody,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  TxOutRef,
  TxRedeemer,
  TxWitnessSet,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import { DataConstr, DataI } from "@harmoniclabs/plutus-data";
import {
  depositDatumCbor,
  depositRedeemerCbor,
  decodeDepositDatumCbor,
  parseCommittedUTxO,
  serializePreSerializedOutput,
  serializeCommit,
  commitRoundTrips,
  UnsupportedCommitOutputError,
  CommitDatumError,
} from "../src/tx/commitDatum";
import {
  buildCommitDraft,
  draftDepositTx,
  hydraDepositAddress,
  minimumLovelaceForOutput,
  mkSimpleBlueprintTx,
  parseCommitRequestJson,
  parseBlueprintTx,
  UnsupportedLegacyOutputError,
  DepositTooLowError,
  InvalidCommitRequestError,
  HYDRA_DEPOSIT_METADATA_LABEL,
  HYDRA_DEPOSIT_TX_NAME,
  NotEnoughFuelError,
} from "../src/tx/commitDraft";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import { hydraScripts } from "../src/tx/scriptCatalogue";
import { HeadId } from "../src/wire/headTypes";

// ---------------------------------------------------------------------------
// Protocol params fixture (same L1 shape as slice 10/15: 4310 utxoCostPerByte,
// zero fee/prices, protocolVersion 11.0, vendored Plutus V3 cost model).
// ---------------------------------------------------------------------------

const GENESIS_PATH = join(
  import.meta.dir,
  "..",
  "contracts",
  "genesis",
  "protocol-parameters-dijkstra.json",
);
const VENDORED_V3_COST_MODEL = (
  JSON.parse(readFileSync(GENESIS_PATH, "utf8")) as { plutusV3CostModel: number[] }
).plutusV3CostModel;

const RAW_L1_PROTOCOL_PARAMETERS = {
  txFeeFixed: 0,
  txFeePerByte: 0,
  utxoCostPerByte: 4310,
  executionUnitPrices: { priceMemory: 0, priceSteps: 0 },
  collateralPercentage: 150,
  committeeMaxTermLength: 365,
  committeeMinSize: 0,
  costModels: { PlutusV3: VENDORED_V3_COST_MODEL },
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
  maxBlockExecutionUnits: { memory: 62000000, steps: 20000000000 },
  maxBlockHeaderSize: 1100,
  maxCollateralInputs: 3,
  maxTxExecutionUnits: { memory: 14000000, steps: 10000000000 },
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
  protocolVersion: { major: 11, minor: 0 },
  stakeAddressDeposit: 2000000,
  stakePoolDeposit: 500000000,
  stakePoolTargetNum: 500,
  treasuryCut: 0.2,
} as const;

const L1_PROTOCOL_PARAMETERS = parseHydraProtocolParametersJson(
  JSON.stringify(RAW_L1_PROTOCOL_PARAMETERS),
  { adjust: false },
);

// ---------------------------------------------------------------------------
// Deterministic fixture constants
// ---------------------------------------------------------------------------

const USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
const OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const OTHER_ADDR_B = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));
const CHANGE_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x55)));

const HEAD_ID_HEX = "a347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f";
const DEADLINE = 1_800_000_000n; // POSIX seconds
const UPPER_SLOT = 12_345n;
const POLICY_TOK_HEX = "44".repeat(28);
const ASSET_NAME_TOK = new Uint8Array(Buffer.from("TOK", "utf8"));

const REF_AB = new TxOutRef({ id: new Hash32("ab".repeat(32)), index: 0 });
const REF_CD = new TxOutRef({ id: new Hash32("cd".repeat(32)), index: 3 });
const REF_EF = new TxOutRef({ id: new Hash32("ef".repeat(32)), index: 2 });
const REF_WALLET = new TxOutRef({ id: new Hash32("fe".repeat(32)), index: 0 });

// Frozen golden vectors for the two-output commit fixture:
//  - ab#0: key address 0x22, 2,500,000 lovelace, inline datum Constr 0 [42]
//  - cd#3: key address 0x11, 1,234,567 lovelace + 2 TOK, no datum
const GOLDEN_PREOUT_AB0 =
  "d8799fd8799fd8799f581c22222222222222222222222222222222222222222222222222222222ffd87a80ffbf40bf401a002625a0ffffd87b9fd8799f182affffd87a80ff";
const GOLDEN_PREOUT_CD3 =
  "d8799fd8799fd8799f581c11111111111111111111111111111111111111111111111111111111ffd87a80ffbf40bf401a0012d687ff581c44444444444444444444444444444444444444444444444444444444bf43544f4b02ffffd87980d87a80ff";
const GOLDEN_DEPOSIT_DATUM_HEX =
  "d8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f1a6b49d2009fd8799fd8799f5820abababababababababababababababababababababababababababababababab00ff5f5840d8799fd8799fd8799f581c22222222222222222222222222222222222222222222222222222222ffd87a80ffbf40bf401a002625a0ffffd87b9fd8799f182aff45ffd87a80ffffffd8799fd8799f5820cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd03ff5f5840d8799fd8799fd8799f581c11111111111111111111111111111111111111111111111111111111ffd87a80ffbf40bf401a0012d687ff581c444444444444444458234444444444444444444444444444444444444444bf43544f4b02ffffd87980d87a80ffffffffff";
const GOLDEN_CLAIM_REDEEMER_HEX = "d87980";
const GOLDEN_RECOVER_3_REDEEMER_HEX = "d87a9f03ff";
const GOLDEN_RECOVER_42_REDEEMER_HEX = "d87a9f182aff";

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function valueWithTokens(): Value {
  return Value.add(
    Value.lovelaces(1_234_567n),
    Value.singleAsset(POLICY_TOK_HEX, ASSET_NAME_TOK, 2n),
  );
}

function mkCommitFixtures(): UTxO[] {
  // `cd#3`: 1,234,567 lovelace + 2 TOK at USER_ADDR.
  const tokenOut = new TxOut({
    address: USER_ADDR,
    value: valueWithTokens(),
  });
  // `ab#0`: 2,500,000 lovelace at OTHER_ADDR with inline datum Constr 0 [42].
  const inlineDatumOut = new TxOut({
    address: OTHER_ADDR,
    value: Value.lovelaces(2_500_000n),
    datum: new DataConstr(0n, [new DataI(42n)]),
  });
  return [
    new UTxO({ utxoRef: REF_CD, resolved: tokenOut }),
    new UTxO({ utxoRef: REF_AB, resolved: inlineDatumOut }),
  ];
}

/** JSON api.yaml direct UTxO map form matching mkCommitFixtures (keys in source order). */
function mkCommitFixturesApiJson(): Record<string, unknown> {
  return {
    [`${"cd".repeat(32)}#3`]: {
      address: USER_ADDR.toString(),
      value: {
        lovelace: 1_234_567,
        [POLICY_TOK_HEX]: { "544f4b": 2 },
      },
      datum: null,
      datumhash: null,
      inlineDatum: null,
      inlineDatumRaw: null,
      inlineDatumhash: null,
      referenceScript: null,
    },
    [`${"ab".repeat(32)}#0`]: {
      address: OTHER_ADDR.toString(),
      value: { lovelace: 2_500_000 },
      datum: null,
      datumhash: null,
      inlineDatum: { constructor: 0, fields: [{ int: 42 }] },
      inlineDatumRaw: "d8799f182aff",
      inlineDatumhash: null,
      referenceScript: null,
    },
  };
}

function mkBlueprintFixture(): {
  blueprint: Tx;
  blueprintHex: string;
  blueprintTxId: string;
  lookupUTxO: UTxO[];
  lookupJson: Record<string, unknown>;
  out0: TxOut;
  out1: TxOut;
  auxData: AuxiliaryData;
} {
  const inOut = new TxOut({ address: USER_ADDR, value: Value.lovelaces(7_000_000n) });
  const out0 = new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(2_000_000n) });
  const out1 = new TxOut({ address: OTHER_ADDR_B, value: Value.lovelaces(3_500_000n) });
  const auxData = new AuxiliaryData({
    metadata: new TxMetadata({ 674: new TxMetadatumText("blueprint-note") }),
  });
  const redeemer = new TxRedeemer({
    tag: 0,
    index: 0,
    data: new DataConstr(0n, []),
    execUnits: new ExBudget({ cpu: 500_000n, mem: 100_000n }),
  });
  const blueprint = new Tx({
    body: new TxBody({
      inputs: [new UTxO({ utxoRef: REF_EF, resolved: inOut })] as [UTxO, ...UTxO[]],
      outputs: [out0, out1],
      fee: 0n,
      ttl: 999_999n,
      validityIntervalStart: 100n,
      auxDataHash: auxData.hash,
    }),
    witnesses: new TxWitnessSet({ redeemers: [redeemer] }),
    isScriptValid: true,
    auxiliaryData: auxData,
  });
  const blueprintHex = hex(new Uint8Array(blueprint.toCborBytes()));
  const blueprintTxId = blueprint.body.hash.toString().toLowerCase();
  const lookup = [new UTxO({ utxoRef: REF_EF, resolved: inOut })];
  const lookupJson = {
    [`${"ef".repeat(32)}#2`]: {
      address: USER_ADDR.toString(),
      value: { lovelace: 7_000_000 },
      datum: null,
      datumhash: null,
      inlineDatum: null,
      inlineDatumRaw: null,
      inlineDatumhash: null,
      referenceScript: null,
    },
  };
  return { blueprint, blueprintHex, blueprintTxId, lookupUTxO: lookup, lookupJson, out0, out1, auxData };
}

// ---------------------------------------------------------------------------
// 1. Datum / redeemer golden vectors and commit serialization
// ---------------------------------------------------------------------------

test("commit datum CBOR equals golden and both commit outputs serialize canonically", () => {
  const fixtures = mkCommitFixtures();
  const commits = parseCommittedUTxO(fixtures);

  // `parseCommittedUTxO` returns TxIn-sorted entries: ab#0 before cd#3.
  expect(commits.length).toBe(2);
  expect(commits[0]!.key).toBe(`${"ab".repeat(32)}#0`);
  expect(commits[1]!.key).toBe(`${"cd".repeat(32)}#3`);

  // preSerializedOutput is `serialise . toData $ toPlutusTxOut`, canonical Plutus Data CBOR.
  expect(hex(commits[0]!.preSerializedOutput)).toBe(GOLDEN_PREOUT_AB0);
  expect(hex(commits[1]!.preSerializedOutput)).toBe(GOLDEN_PREOUT_CD3);
  expect(hex(commits[0]!.preSerializedOutput)).toBe(
    hex(serializePreSerializedOutput(fixtures[1]!.resolved)),
  );
  expect(hex(commits[1]!.preSerializedOutput)).toBe(
    hex(serializePreSerializedOutput(fixtures[0]!.resolved)),
  );

  const datumCbor = depositDatumCbor({
    headId: HEAD_ID_HEX,
    deadline: DEADLINE,
    commits,
  });
  expect(hex(datumCbor)).toBe(GOLDEN_DEPOSIT_DATUM_HEX);
  expect(datumCbor.length).toBe(306);
  // HeadId object form (wire/headTypes HeadId.bytes) produces the same datum.
  expect(
    hex(
      depositDatumCbor({
        headId: new HeadId(hexBytes(HEAD_ID_HEX)),
        deadline: DEADLINE,
        commits,
      }),
    ),
  ).toBe(GOLDEN_DEPOSIT_DATUM_HEX);

  // Round-trip decodes headId, deadline, commit refs and preSerializedOutput bytes.
  const decoded = decodeDepositDatumCbor(datumCbor);
  expect(decoded).not.toBeNull();
  expect(decoded!.headIdHex).toBe(HEAD_ID_HEX);
  expect(decoded!.deadline).toBe(DEADLINE);
  expect(decoded!.commits.map((c) => `${c.txIdHex}#${c.index}`)).toEqual([
    `${"ab".repeat(32)}#0`,
    `${"cd".repeat(32)}#3`,
  ]);
  expect(hex(decoded!.commits[0]!.preSerializedOutput)).toBe(GOLDEN_PREOUT_AB0);
  expect(hex(decoded!.commits[1]!.preSerializedOutput)).toBe(GOLDEN_PREOUT_CD3);
  expect(decoded!.commits.every((c) => commitRoundTrips(c))).toBe(true);

  // Redeemer golden CBOR: Claim = Constr 0 [], Recover n = Constr 1 [DataI n].
  expect(hex(depositRedeemerCbor({ kind: "claim" }))).toBe(GOLDEN_CLAIM_REDEEMER_HEX);
  expect(hex(depositRedeemerCbor({ kind: "recover", count: 3n }))).toBe(GOLDEN_RECOVER_3_REDEEMER_HEX);
  expect(hex(depositRedeemerCbor({ kind: "recover", count: 42n }))).toBe(GOLDEN_RECOVER_42_REDEEMER_HEX);

  // Input validation / unsupported representations.
  expect(() => depositDatumCbor({ headId: "aa".repeat(27), deadline: DEADLINE, commits })).toThrow(
    CommitDatumError,
  );
  console.log(
    `event=commit_datum_golden commits=2 datum_bytes=${datumCbor.length} ` +
      `preout_bytes=${commits.map((c) => c.preSerializedOutput.length).join(",")} ` +
      `claim=${GOLDEN_CLAIM_REDEEMER_HEX} recover3=${GOLDEN_RECOVER_3_REDEEMER_HEX} ok=true`,
  );
});

test("serializeCommit rejects reference scripts and Byron outputs like Haskell", () => {
  // Reference script on an output -> parseCommittedUTxO / rejectByron input fails.
  const script = new Script(ScriptType.PlutusV3, hexBytes("0100"));
  const withRefScript = new TxOut({
    address: OTHER_ADDR,
    value: Value.lovelaces(2_000_000n),
    refScript: script,
  });
  expect(() => serializeCommit(REF_AB, withRefScript)).toThrow(UnsupportedCommitOutputError);
  try {
    serializeCommit(REF_AB, withRefScript);
  } catch (err) {
    expect((err as UnsupportedCommitOutputError).reason).toBe("reference_script");
  }

  // Byron address output (PaymentCredential + Byron type marker as slice 11 test).
  const byronAddr = new Address({
    network: "mainnet",
    paymentCreds: Credential.keyHash(new Uint8Array(28).fill(0xff)),
    type: "byron",
  });
  expect(byronAddr.type).toBe("byron");
  const byronOut = new TxOut({ address: byronAddr, value: Value.lovelaces(2_000_000n) });
  expect(() => serializeCommit(REF_AB, byronOut)).toThrow(UnsupportedCommitOutputError);
  try {
    serializeCommit(REF_AB, byronOut);
  } catch (err) {
    expect((err as UnsupportedCommitOutputError).reason).toBe("byron_address");
  }
});

function hexBytes(h: string): Uint8Array {
  return new Uint8Array(Buffer.from(h, "hex"));
}

// ---------------------------------------------------------------------------
// 2. Simple /commit request path (direct UTxO + SimpleCommitRequest)
// ---------------------------------------------------------------------------

test("simple commit path parses direct UTxO / utxoToCommit forms and returns API tx envelope", () => {
  const requestJson = mkCommitFixturesApiJson();

  // Both direct UTxO map and SimpleCommitRequest wrapper parse to the same UTxO set.
  const directParsed = parseCommitRequestJson(requestJson);
  expect(directParsed.kind).toBe("simple");
  const wrappedParsed = parseCommitRequestJson({ utxoToCommit: requestJson });
  expect(wrappedParsed.kind).toBe("simple");
  if (directParsed.kind !== "simple" || wrappedParsed.kind !== "simple") throw new Error("kind");
  expect(directParsed.utxoToCommit.map((u) => `${u.utxoRef.id.toString()}#${u.utxoRef.index}`)).toEqual(
    wrappedParsed.utxoToCommit.map((u) => `${u.utxoRef.id.toString()}#${u.utxoRef.index}`),
  );
  expect(directParsed.utxoToCommit.length).toBe(2);

  // Simple blueprint from the parsed UTxO: body inputs = refs, no outputs, fee 0.
  const simpleBlueprint = mkSimpleBlueprintTx(directParsed.utxoToCommit);
  expect(simpleBlueprint.body.outputs.length).toBe(0);
  expect(simpleBlueprint.body.fee).toBe(0n);
  expect(simpleBlueprint.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`)).toEqual([
    `${"ab".repeat(32)}#0`,
    `${"cd".repeat(32)}#3`,
  ]);

  const result = buildCommitDraft({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headId: HEAD_ID_HEX,
    deadline: DEADLINE,
    upperSlot: UPPER_SLOT,
    request: requestJson,
  });

  // Datum / deposit output.
  expect(result.requestKind).toBe("simple");
  expect(hex(result.depositDatumCbor)).toBe(GOLDEN_DEPOSIT_DATUM_HEX);
  expect(result.depositOutputIndex).toBe(0);
  expect(result.tx.body.outputs.length).toBe(1);
  expect(result.depositOutput.address.toString()).toBe(hydraDepositAddress("testnet").toString());
  expect(result.depositAddress.paymentCreds.hash.toString().toLowerCase()).toBe(
    hydraScripts().catalogue.depositScriptHash,
  );
  expect(result.depositValue.lovelaces).toBe(3_734_567n);
  expect(result.depositOutput.value.toJson()).toEqual({
    "": { "": "3734567" },
    [POLICY_TOK_HEX]: { "544f4b": "2" },
  });
  expect(result.tx.body.outputs[0]!.datum).toBeInstanceOf(DataConstr);

  // Body invariants (depositTx port): inputs sorted, fee 0, invalidHereafter=upperSlot,
  // invalidBefore cleared, metadata 55555 HydraV2/DepositTx.
  expect(result.tx.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`)).toEqual([
    `${"ab".repeat(32)}#0`,
    `${"cd".repeat(32)}#3`,
  ]);
  expect(result.tx.body.fee).toBe(0n);
  expect(result.tx.body.ttl).toBe(UPPER_SLOT);
  expect(result.tx.body.validityIntervalStart).toBeUndefined();
  expect(result.tx.auxiliaryData?.metadata?.toJson()).toEqual({
    [String(HYDRA_DEPOSIT_METADATA_LABEL)]: { text: HYDRA_DEPOSIT_TX_NAME },
  });
  expect(result.blueprintChange).toBeUndefined();
  expect(result.walletChange).toBeUndefined();
  expect(result.fee).toBe(0n);

  // API DraftCommitTxResponse: cardano-cli Transaction text envelope.
  expect(Object.keys(result.response).sort()).toEqual(["cborHex", "description", "txId", "type"]);
  expect(result.response.type).toBe("Tx ConwayEra");
  expect(result.response.description).toBe("");
  expect(result.response.txId).toBe(result.txIdHex);
  expect(result.response.cborHex.length).toBe(result.txSize * 2);
  const roundTrip = Tx.fromCbor(hexBytes(result.response.cborHex));
  expect(roundTrip.body.hash.toString().toLowerCase()).toBe(result.txIdHex);
  expect(roundTrip.body.outputs.length).toBe(1);
  expect(roundTrip.body.ttl).toBe(UPPER_SLOT);

  // Acceptance 3: simple fixture tx size is frozen golden (reported in log event too).
  expect(result.txSize).toBe(539);
  expect(result.bodySize).toBe(509);
  expect(result.exUnits).toEqual([]);
  expect(result.totalExUnitsMem).toBe(0n);
  expect(result.totalExUnitsSteps).toBe(0n);
});

// ---------------------------------------------------------------------------
// 3. Full blueprint path (FullCommitRequest) with changeAddress and no change
// ---------------------------------------------------------------------------

test("full blueprint path preserves inputs/outputs/witnesses/aux and adds change", () => {
  const fx = mkBlueprintFixture();
  const request = {
    blueprintTx: {
      cborHex: fx.blueprintHex,
      description: "",
      type: "Tx ConwayEra",
      txId: fx.blueprintTxId,
    },
    utxo: fx.lookupJson,
    changeAddress: CHANGE_ADDR.toString(),
  };

  const parsed = parseCommitRequestJson(request);
  expect(parsed.kind).toBe("full");
  if (parsed.kind !== "full") throw new Error("kind");
  expect(parsed.blueprintTx.body.hash.toString().toLowerCase()).toBe(fx.blueprintTxId);
  expect(parsed.lookupUTxO.length).toBe(1);
  expect(parsed.changeAddress?.toString()).toBe(CHANGE_ADDR.toString());

  // Envelope txId mismatch is checked (IsTx FromJSON consistency).
  expect(() =>
    parseBlueprintTx({
      cborHex: fx.blueprintHex,
      description: "",
      type: "Tx ConwayEra",
      txId: "00".repeat(32),
    }),
  ).toThrow(InvalidCommitRequestError);

  const result = buildCommitDraft({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headId: HEAD_ID_HEX,
    deadline: DEADLINE,
    upperSlot: UPPER_SLOT,
    request,
  });

  // Blueprint input preserved.
  expect(result.requestKind).toBe("full");
  expect(result.blueprintInputKeys).toEqual([`${"ef".repeat(32)}#2`]);
  expect(result.tx.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`)).toEqual([
    `${"ef".repeat(32)}#2`,
  ]);

  // Blueprint outputs preserved as the deposited L2 outputs (commit datum refs use
  // blueprintTxId#0, #1 and preSerializedOutput equals the blueprint outputs' canonical data).
  expect(result.blueprintOutputs.length).toBe(2);
  expect(hex(result.blueprintOutputs[0]!.toCborBytes())).toBe(hex(fx.out0.toCborBytes()));
  expect(hex(result.blueprintOutputs[1]!.toCborBytes())).toBe(hex(fx.out1.toCborBytes()));
  expect(result.committed.map((c) => c.key)).toEqual([
    `${fx.blueprintTxId}#0`,
    `${fx.blueprintTxId}#1`,
  ]);
  expect(result.committed[0]!.utxoRef.id.toString().toLowerCase()).toBe(fx.blueprintTxId);
  expect(hex(result.committed[0]!.preSerializedOutput)).toBe(hex(serializePreSerializedOutput(fx.out0)));
  expect(hex(result.committed[1]!.preSerializedOutput)).toBe(hex(serializePreSerializedOutput(fx.out1)));
  expect(result.depositValue.lovelaces).toBe(5_500_000n);

  // Output order: deposit output first, change address gets leftover (7m - 5.5m - 0 fee).
  expect(result.tx.body.outputs.length).toBe(2);
  expect(result.tx.body.outputs[0]!.value.lovelaces).toBe(5_500_000n);
  expect(result.blueprintChange).toBeDefined();
  expect(result.tx.body.outputs[1]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[1]!.value.lovelaces).toBe(1_500_000n);
  expect(result.tx.body.outputs[1]!.datum).toBeUndefined();

  // Validity reset: invalidBefore cleared, invalidHereafter replaced by upperSlot.
  expect(result.tx.body.ttl).toBe(UPPER_SLOT);
  expect(result.tx.body.validityIntervalStart).toBeUndefined();

  // Aux data merge: blueprint metadata 674 preserved, Hydra label 55555 added;
  // auxDataHash matches merged aux hash; blueprint redeemer witness preserved.
  expect(result.tx.auxiliaryData?.metadata?.toJson()).toEqual({
    "674": { text: "blueprint-note" },
    [String(HYDRA_DEPOSIT_METADATA_LABEL)]: { text: HYDRA_DEPOSIT_TX_NAME },
  });
  expect(result.tx.body.auxDataHash?.toString()).toBe(result.tx.auxiliaryData?.hash.toString());
  expect(result.tx.witnesses.redeemers?.length).toBe(1);
  expect(result.tx.witnesses.redeemers![0]!.execUnits.mem).toBe(100_000n);
  expect(result.tx.witnesses.redeemers![0]!.execUnits.cpu).toBe(500_000n);

  // Acceptance 3: exUnits reported/preserved exactly.
  expect(result.exUnits).toEqual([{ tag: 0, index: 0, mem: 100_000n, steps: 500_000n }]);
  expect(result.totalExUnitsMem).toBe(100_000n);
  expect(result.totalExUnitsSteps).toBe(500_000n);
  // Acceptance 3: full fixture tx/body bytes pinned golden (reported in log event too).
  expect(result.txSize).toBe(489);
  expect(result.bodySize).toBe(422);
  console.log(
    `event=commit_draft_report kind=full tx_bytes=${result.txSize} body_bytes=${result.bodySize} ` +
      `ex_units_mem=${result.totalExUnitsMem.toString()} ex_units_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );

  // Response envelope decodes to the same txId/body.
  const decoded = Tx.fromCbor(hexBytes(result.response.cborHex));
  expect(decoded.body.hash.toString().toLowerCase()).toBe(result.response.txId);
  expect(decoded.body.outputs.length).toBe(2);

  // No changeAddress: outputs are only [depositOutput]; blueprint inputs/outputs still preserved.
  const noChangeRequest = { blueprintTx: { cborHex: fx.blueprintHex, description: "", type: "Tx ConwayEra" }, utxo: fx.lookupJson };
  const noChange = buildCommitDraft({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headId: HEAD_ID_HEX,
    deadline: DEADLINE,
    upperSlot: UPPER_SLOT,
    request: noChangeRequest,
  });
  expect(noChange.tx.body.outputs.length).toBe(1);
  expect(noChange.blueprintChange).toBeUndefined();
  expect(noChange.tx.body.outputs[0]!.value.lovelaces).toBe(5_500_000n);
  expect(noChange.txSize).toBe(450);
  expect(noChange.bodySize).toBe(383);
  expect(noChange.blueprintInputKeys).toEqual([`${"ef".repeat(32)}#2`]);
  expect(noChange.committed.map((c) => c.key)).toEqual([
    `${fx.blueprintTxId}#0`,
    `${fx.blueprintTxId}#1`,
  ]);
  expect(noChange.tx.witnesses.redeemers?.length).toBe(1);
  expect(
    (noChange.tx.auxiliaryData?.metadata?.toJson() as Record<string, unknown>)["674"],
  ).toEqual({ text: "blueprint-note" });
});

// ---------------------------------------------------------------------------
// 4. Min-UTxO boundaries (lookup rejectLowDeposits + deposit-output observability)
// ---------------------------------------------------------------------------

test("commit below min-UTxO boundaries fails with named DepositTooLow errors", () => {
  const oneOutRequest = (amount: bigint): Record<string, unknown> => ({
    [`${"ab".repeat(32)}#0`]: {
      address: USER_ADDR.toString(),
      value: { lovelace: amount.toString() },
      datum: null,
      datumhash: null,
      inlineDatum: null,
      inlineDatumRaw: null,
      inlineDatumhash: null,
      referenceScript: null,
    },
  });
  const baseArgs = {
    network: "testnet" as const,
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headId: HEAD_ID_HEX,
    deadline: DEADLINE,
    upperSlot: UPPER_SLOT,
  };

  // 857,689 lovelace is one byte below the plain key-output min (857,690) -> lookup boundary.
  let lookupErr: DepositTooLowError | undefined;
  try {
    buildCommitDraft({ ...baseArgs, request: oneOutRequest(857_689n) });
  } catch (err) {
    lookupErr = err as DepositTooLowError;
  }
  expect(lookupErr).toBeInstanceOf(DepositTooLowError);
  expect(lookupErr!.name).toBe("DepositTooLow");
  expect(lookupErr!.source).toBe("lookup_utxo");
  expect(lookupErr!.providedValue).toBe(857_689n);
  expect(lookupErr!.minimumValue).toBe(857_690n);
  expect(lookupErr!.message).toContain("DepositTooLow");

  // 1,525,739 passes per-output lookup min but is one lovelace below the deposit
  // output min with the inline datum (1,525,740) -> unobservable deposit boundary.
  let depositErr: DepositTooLowError | undefined;
  try {
    buildCommitDraft({ ...baseArgs, request: oneOutRequest(1_525_739n) });
  } catch (err) {
    depositErr = err as DepositTooLowError;
  }
  expect(depositErr).toBeInstanceOf(DepositTooLowError);
  expect(depositErr!.name).toBe("DepositTooLow");
  expect(depositErr!.source).toBe("deposit_output");
  expect(depositErr!.providedValue).toBe(1_525_739n);
  expect(depositErr!.minimumValue).toBe(1_525_740n);

  // Exactly at the deposit min boundary passes the checks.
  const exact = buildCommitDraft({ ...baseArgs, request: oneOutRequest(1_525_740n) });
  expect(exact.depositValue.lovelaces).toBe(1_525_740n);
  expect(minimumLovelaceForOutput(exact.depositOutput, 4310n)).toBe(1_525_740n);
  expect(exact.tx.body.outputs[0]!.value.lovelaces).toBe(1_525_740n);

  // Direct draftDepositTx exposes the same min calculation.
  const bp = mkSimpleBlueprintTx([
    new UTxO({
      utxoRef: REF_AB,
      resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(1_525_740n) }),
    }),
  ]);
  const draft = draftDepositTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headId: HEAD_ID_HEX,
    blueprintTx: bp,
    lookupUTxO: [new UTxO({ utxoRef: REF_AB, resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(1_525_740n) }) })],
    upperSlot: UPPER_SLOT,
    deadline: DEADLINE,
  });
  expect(minimumLovelaceForOutput(draft.depositOutput, 4310n)).toBe(1_525_740n);
});

test("Byron lookup outputs raise named UnsupportedLegacyOutput", () => {
  const byronAddr = new Address({
    network: "mainnet",
    paymentCreds: Credential.keyHash(new Uint8Array(28).fill(0xff)),
    type: "byron",
  });
  const byronOut = new TxOut({ address: byronAddr, value: Value.lovelaces(2_000_000n) });
  const req = [new UTxO({ utxoRef: REF_AB, resolved: byronOut })];
  let err: UnsupportedLegacyOutputError | undefined;
  try {
    buildCommitDraft({
      network: "testnet",
      protocolParams: L1_PROTOCOL_PARAMETERS,
      headId: HEAD_ID_HEX,
      deadline: DEADLINE,
      upperSlot: UPPER_SLOT,
      request: req,
    });
  } catch (e) {
    err = e as UnsupportedLegacyOutputError;
  }
  expect(err).toBeInstanceOf(UnsupportedLegacyOutputError);
  expect(err!.name).toBe("UnsupportedLegacyOutput");
  expect(err!.byronAddress.length).toBeGreaterThan(0);
});

// ---------------------------------------------------------------------------
// 5. Wallet fee balance + signer selection
// ---------------------------------------------------------------------------

test("wallet fee balance adds fuel input, change output, and selects only required signer", () => {
  const seed = new Uint8Array(32).fill(0x42);
  const unrelatedSeed = new Uint8Array(32).fill(0x43);
  const pub = signEd25519_sync(new Uint8Array(32), seed).pubKey;
  const walletKeyHash = hex(blake2b_224(pub));
  const walletAddr = Address.testnet(Credential.keyHash(hexBytes(walletKeyHash)));

  const fuel = new UTxO({
    utxoRef: REF_WALLET,
    resolved: new TxOut({ address: walletAddr, value: Value.lovelaces(3_000_000n) }),
  });
  const commitOut = new TxOut({ address: USER_ADDR, value: Value.lovelaces(5_000_000n) });
  const request = {
    [`${"ab".repeat(32)}#0`]: {
      address: USER_ADDR.toString(),
      value: { lovelace: 5_000_000 },
      datum: null,
      datumhash: null,
      inlineDatum: null,
      inlineDatumRaw: null,
      inlineDatumhash: null,
      referenceScript: null,
    },
  };
  const result = buildCommitDraft({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headId: HEAD_ID_HEX,
    deadline: DEADLINE,
    upperSlot: UPPER_SLOT,
    request,
    wallet: {
      utxos: [fuel],
      changeAddress: walletAddr,
      signingKeys: [unrelatedSeed, seed],
      fee: 200_000n,
    },
  });

  // Fee + wallet change pinned by construction; inputs include blueprint input + fuel.
  expect(result.fee).toBe(200_000n);
  expect(result.tx.body.fee).toBe(200_000n);
  expect(result.tx.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`)).toEqual([
    `${"ab".repeat(32)}#0`,
    `${"fe".repeat(32)}#0`,
  ]);
  expect(result.walletInputKeys).toEqual([`${"fe".repeat(32)}#0`]);
  expect(result.tx.body.outputs.length).toBe(2);
  expect(result.tx.body.outputs[0]!.value.lovelaces).toBe(5_000_000n);
  expect(result.walletChange).toBeDefined();
  expect(result.tx.body.outputs[1]!.address.toString()).toBe(walletAddr.toString());
  expect(result.tx.body.outputs[1]!.value.lovelaces).toBe(2_800_000n);
  expect(result.walletChangeLovelaces).toBe(2_800_000n);

  // Only the wallet key that owns the fuel input is selected; unrelated key is skipped.
  expect(result.selectedSignerHashes).toEqual([walletKeyHash]);
  expect(result.addedWitnesses).toBe(1);
  const vkeyHashes = (result.tx.witnesses.vkeyWitnesses ?? []).map((w) => w.vkey.hash.toString().toLowerCase());
  expect(vkeyHashes).toEqual([walletKeyHash]);
  const unrelatedPub = signEd25519_sync(new Uint8Array(32), unrelatedSeed).pubKey;
  expect(hex(blake2b_224(unrelatedPub))).not.toBe(walletKeyHash);

  // Response decodes to a complete-for-wallet tx id.
  const decoded = Tx.fromCbor(hexBytes(result.response.cborHex));
  expect(decoded.body.hash.toString().toLowerCase()).toBe(result.response.txId);
  expect(decoded.body.inputs.length).toBe(2);
  expect(decoded.body.outputs.length).toBe(2);
});

test("wallet fee balance rejects dust change below min-UTxO with NotEnoughFuelError", () => {
  const seed = new Uint8Array(32).fill(0x44);
  const pub = signEd25519_sync(new Uint8Array(32), seed).pubKey;
  const walletAddr = Address.testnet(Credential.keyHash(hex(blake2b_224(pub))));
  const fuel = new UTxO({
    utxoRef: REF_WALLET,
    resolved: new TxOut({ address: walletAddr, value: Value.lovelaces(200_100n) }),
  });
  const request = {
    [`${"ab".repeat(32)}#0`]: {
      address: USER_ADDR.toString(),
      value: { lovelace: 5_000_000 },
      datum: null,
      datumhash: null,
      inlineDatum: null,
      inlineDatumRaw: null,
      inlineDatumhash: null,
      referenceScript: null,
    },
  };
  let err: NotEnoughFuelError | undefined;
  try {
    buildCommitDraft({
      network: "testnet",
      protocolParams: L1_PROTOCOL_PARAMETERS,
      headId: HEAD_ID_HEX,
      deadline: DEADLINE,
      upperSlot: UPPER_SLOT,
      request,
      wallet: {
        utxos: [fuel],
        changeAddress: walletAddr,
        signingKeys: [seed],
        fee: 200_000n,
      },
    });
  } catch (e) {
    err = e as NotEnoughFuelError;
  }
  expect(err).toBeInstanceOf(NotEnoughFuelError);
  expect(err!.name).toBe("NotEnoughFuel");
  expect(err!.requiredFee).toBe(200_000n);
  expect(err!.availableLovelace).toBe(200_100n);
});
