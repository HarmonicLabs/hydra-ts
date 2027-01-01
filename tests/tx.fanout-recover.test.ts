/**
 * Slice 19 — Fanout / PartialFanout / FinalPartialFanout + Recover L1 tx builders.
 *
 * Acceptance coverage:
 *  1. frozen datum/redeemer/proof CBOR equal golden and script exUnits equal golden
 *     for full Fanout, PartialFanout (Closed -> FanoutProgress and FanoutProgress ->
 *     FanoutProgress), FinalPartialFanout and Deposit.Recover;
 *  2. partial fanout above deployedFanoutBatchSize 29 splits with
 *     `splitFanoutBatches` or throws `FanoutBatchTooLargeError` carrying the named
 *     limit 29, with a golden boundary case for exactly 29 outputs;
 *  3. Recover spends the deposit output (v_deposit `Recover n`) and emits the
 *     deposited commits as the first `n` outputs, accepted by the vendored script.
 *
 * Golden provenance (pinned cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525, hydra-node 2.5.0):
 *  - `Hydra.Contract.HeadState`: `Input` `makeIsDataIndexed` Fanout=4,
 *    PartialFanout=5, FinalPartialFanout=6; `Fanout {numberOfFanoutOutputs,
 *    proof, crsRef}` = `Constr 4 [I n, B 48-byte compressed G1, TxOutRef]`;
 *    `PartialFanout {numberOfPartialOutputs, crsRef}` = `Constr 5 [I n, TxOutRef]`;
 *    `FinalPartialFanout {numberOfPartialOutputs, proof, crsRef}` =
 *    `Constr 6 [I n, B 48-byte compressed G1, TxOutRef]`; `State.FanoutProgress`
 *    = `Constr 3 [Constr 0 [headId, parties, contestationDeadline,
 *    accumulatorCommitment, headAdaOverhead]]`; `Deposit.Recover n` =
 *    `Constr 1 [I n]`.
 *  - `Hydra.Tx.Fanout`: full fanout burns all head tokens (μHead `Burn` =
 *    `Constr 1 []`), proof = createMembershipProof over all fanout outputs = G1
 *    generator (empty quotient, `mustDistributeAll`); PartialFanout emits the
 *    continuing head output first with the reduced value and the new datum
 *    commitment as the on-chain proof; FinalPartialFanout burns tokens with the
 *    quotient proof over `remainingAccumulator` (generator when draining it).
 *  - On-chain element hashes (`txOutsToSubsetScalars` = `blake2b_224 (hashTxOuts
 *    [txOut])`, `hashTxOuts = sha2_256 . serialiseData`) use the ledger
 *    `serialiseData` encoding (DEFINITE-length DataMaps), while slice 07/09's
 *    `utxoToElement` uses @harmoniclabs/plutus-data `dataToCbor` (INDEFINITE maps;
 *    same trap slice 17 hit for decrement). Fanout fixtures therefore build their
 *    accumulators with `buildOnChainAccumulator` / `onChainElementFromTxOut` so the
 *    on-chain polynomial `P_S(tau)` matches the closed datum commitment; the
 *    slice-07 element fix is deferred outside slice 19 Files.
 *  - Like slices 15-18 there is no Haskell hydra-tx binary in the pinned image, so
 *    datum/redeemer/proof CBOR goldens pin the Haskell layout produced by the
 *    canonical Plutus Data encoder (frozen here, verified structurally) and exUnits
 *    are frozen from the builder's CEK evaluation of the vendored νHead/νCRS/
 *    μHead/v_deposit scripts; each build logs one machine-readable
 *    `event=fanout_tx_build` / `event=partial_fanout_tx_build` /
 *    `event=final_partial_fanout_tx_build` / `event=recover_tx_build` line.
 */
import { test, expect } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Credential,
  Hash32,
  Tx,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataB,
  DataConstr,
  DataI,
  dataFromCbor,
  dataToCbor,
} from "@harmoniclabs/plutus-data";
import { normalizedGenesisInfos, slotToPOSIX, type GenesisInfos } from "@harmoniclabs/buildooor";
import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
} from "../src/crypto/hydraKeys";
import {
  build,
  computeG1CommitmentBytes,
} from "../src/accumulator/accumulator";
import { createCRSG2DatumData, crsG2Points, DEFAULT_CRS_G2_ITEMS } from "../src/accumulator/g2Datum";
import { checkMembershipPairing } from "../src/accumulator/proof";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import { OnChainId } from "../src/tx/params";
import { HYDRA_METADATA_LABEL, hydraHeadAddress } from "../src/tx/init";
import { hydraScriptArtifacts } from "../src/tx/scriptCatalogue";
import { mkHeadTokenScript } from "../src/tx/headId";
import { closedDatum, closedDatumCbor, decodeClosedDatum } from "../src/tx/close";
import { depositDatum } from "../src/tx/commitDatum";
import { serialiseDataOnChain } from "../src/tx/decrement";
import {
  FanoutBatchTooLargeError,
  FANOUT_BATCH_SIZE,
  HYDRA_FANOUT_TX_NAME,
  HYDRA_FINAL_PARTIAL_FANOUT_TX_NAME,
  HYDRA_PARTIAL_FANOUT_TX_NAME,
  PartialFanoutLastBatchError,
  buildFanoutTx,
  buildFinalPartialFanoutTx,
  buildOnChainAccumulator,
  buildPartialFanoutTx,
  decodeFanoutProgressDatum,
  fanoutProgressDatum,
  fanoutProgressFromClosed,
  onChainElementFromTxOut,
  splitFanoutBatches,
} from "../src/tx/fanout";
import {
  HYDRA_RECOVER_TX_NAME,
  RecoverTxError,
  buildRecoverTx,
  decodeRecoverRedeemer,
  recoverRedeemerCbor,
} from "../src/tx/recover";

// ---------------------------------------------------------------------------
// Protocol params fixture (same L1 shape as slices 10/15/16/17/18).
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

// Boundary-batch fixture: 29 outputs cost 10,738,836,561 exSteps on this cost
// model, above the 10B cap used by the shared fixture above; the same params with
// a raised cap are used only to freeze the 29-output golden exUnits.
const L1_WIDE_BUDGET = parseHydraProtocolParametersJson(
  JSON.stringify({
    ...RAW_L1_PROTOCOL_PARAMETERS,
    maxTxExecutionUnits: { memory: 140000000, steps: 100000000000 },
  }),
  { adjust: false },
);

// ---------------------------------------------------------------------------
// Deterministic fixture
// ---------------------------------------------------------------------------

const GENESIS: GenesisInfos = {
  systemStartPosixMs: 1_600_000_000_000,
  slotLengthMs: 1000,
  startSlotNo: 0,
};
const NORMALIZED_GENESIS = normalizedGenesisInfos(GENESIS);
function slotPosix(slot: bigint): bigint {
  return BigInt(slotToPOSIX(Number(slot), NORMALIZED_GENESIS));
}

const USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
const OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const CHANGE_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x55)));

const SEED = new TxOutRef({ id: new Hash32("ab".repeat(32)), index: 0 });
const HEAD_INPUT = new TxOutRef({ id: new Hash32("11".repeat(32)), index: 0 });
const PROGRESS_INPUT = new TxOutRef({ id: new Hash32("12".repeat(32)), index: 0 });
const DEPOSIT_INPUT = new TxOutRef({ id: new Hash32("22".repeat(32)), index: 0 });
const WALLET_INPUT = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });
const HEAD_REF = new TxOutRef({ id: new Hash32("0a".repeat(32)), index: 0 });
const CRS_REF = new TxOutRef({ id: new Hash32("0b".repeat(32)), index: 0 });
const COMMIT_A_REF = new TxOutRef({ id: new Hash32("d1".repeat(32)), index: 0 });
const COMMIT_B_REF = new TxOutRef({ id: new Hash32("d2".repeat(32)), index: 0 });

const PARTY_KEYS = [
  { signingKey: generateSigningKey("alice"), seed: "alice" },
  { signingKey: generateSigningKey("bob"), seed: "bob" },
  { signingKey: generateSigningKey("zcarol-17"), seed: "zcarol-17" },
];
const PARTIES = PARTY_KEYS.map((entry) => deriveParty(entry.signingKey));
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));

const HEAD_POLICY = mkHeadTokenScript(SEED);
const HEAD_ID_HEX = HEAD_POLICY.hashHex;
const HEAD_ID_BYTES = new Uint8Array(HEAD_POLICY.hash); // == a347e9e4... (== headId policy)
const HYDRA_HEAD_V2_NAME = new Uint8Array(Buffer.from("HydraHeadV2", "utf8"));

const DEADLINE_SLOT = 20_000n;
const CONTESTATION_DEADLINE = slotPosix(19_995n);
const HEAD_ADA_OVERHEAD = 3_000_000n;

const ARTIFACTS = hydraScriptArtifacts();

// ---------------------------------------------------------------------------
// Frozen goldens (Haskell/layout/CEK evaluation; see header provenance).
// ---------------------------------------------------------------------------

const GOLDEN_G1_GENERATOR_HEX =
  "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";

// Fanout fixture: l2 = [e1: 2 ADA USER, e2: 1.5 ADA OTHER], overhead 3 ADA,
// deadline slot 20000; on-chain accumulator commitment 80a9f7...
const GOLDEN_FANOUT_CLOSED_DATUM_HEX =
  "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff0102801b00000174889f9978583080a9f7d6cb23c6887dc6e51b740a9e954a43f18714b17de9aed104f7c5b665aebbe591b872fdbf18001f402e137cf3d21a002dc6c0ffff";
const GOLDEN_FANOUT_REDEEMER_HEX =
  "d87d9f02583097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bbd8799f58200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00ffff";
const GOLDEN_FANOUT_MEM = 1616450n;
const GOLDEN_FANOUT_STEPS = 4164234203n;
const GOLDEN_FANOUT_MINT_MEM = 693609n;
const GOLDEN_FANOUT_MINT_STEPS = 123420580n;
const GOLDEN_FANOUT_BODY = 523;
const GOLDEN_FANOUT_TX = 4248;
const GOLDEN_FANOUT_FEE = 2n;
const GOLDEN_FANOUT_CHANGE = 7999998n;

// Partial fanout fixture: distribute e1 (2 ADA) leaving e2 (1.5 ADA);
// remaining commitment 813e3e13...
const GOLDEN_PARTIAL_DATUM_HEX =
  "d87c9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ff1b00000174889f99785830813e3e1301d0a556fdf13f67d765e650d1856a49ba69bbd70f1e44665179d82cc9893c6616d1d7b2d63a667a284290291a002dc6c0ffff";
const GOLDEN_PARTIAL_REDEEMER_HEX =
  "d87e9f01d8799f58200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00ffff";
const GOLDEN_PARTIAL_PROOF_HEX =
  "813e3e1301d0a556fdf13f67d765e650d1856a49ba69bbd70f1e44665179d82cc9893c6616d1d7b2d63a667a28429029";
const GOLDEN_PARTIAL_MEM = 1719024n;
const GOLDEN_PARTIAL_STEPS = 4273650280n;
const GOLDEN_PARTIAL_BODY = 736;
const GOLDEN_PARTIAL_TX = 832;
const GOLDEN_PARTIAL_FEE = 2n;
const GOLDEN_PARTIAL_CHANGE = 4999998n;

// FinalPartialFanout fixture: distribute e2 from FanoutProgress state with
// remainingAccumulator = {e2}; proof = G1 generator.
const GOLDEN_FINAL_REDEEMER_HEX =
  "d87f9f01583097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bbd8799f58200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00ffff";
const GOLDEN_FINAL_MEM = 1433009n;
const GOLDEN_FINAL_STEPS = 3955979782n;
const GOLDEN_FINAL_MINT_MEM = 639649n;
const GOLDEN_FINAL_MINT_STEPS = 113885792n;
const GOLDEN_FINAL_BODY = 484;
const GOLDEN_FINAL_TX = 4222;
const GOLDEN_FINAL_FEE = 2n;
const GOLDEN_FINAL_CHANGE = 7999998n;

// 29-output boundary partial fanout golden (deployedFanoutBatchSize = 29).
const GOLDEN_PARTIAL29_DATUM_HEX =
  "d87c9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ff1b00000174889f99785830913f6819180279b39d605f998ff3c6436f43bc1daa75bd62880fb0435c27188735a39b75b0de8d04ac922b000d2ddad81a002dc6c0ffff";
const GOLDEN_PARTIAL29_REDEEMER_HEX =
  "d87e9f181dd8799f58200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00ffff";
const GOLDEN_PARTIAL29_PROOF_HEX =
  "913f6819180279b39d605f998ff3c6436f43bc1daa75bd62880fb0435c27188735a39b75b0de8d04ac922b000d2ddad8";
const GOLDEN_PARTIAL29_MEM = 9616381n;
const GOLDEN_PARTIAL29_STEPS = 10738836561n;
const GOLDEN_PARTIAL29_BODY = 1829;
const GOLDEN_PARTIAL29_TX = 1930;
const GOLDEN_PARTIAL29_FEE = 2n;
const GOLDEN_PARTIAL29_CHANGE = 4999998n;

// Recover fixture: two deposited outputs (2 ADA USER, 1.5 ADA OTHER), deposit
// deadline slotPosix(19995), lower bound slot 20000.
const GOLDEN_RECOVER_REDEEMER_HEX = "d87a9f02ff";
const GOLDEN_RECOVER_MEM = 168755n;
const GOLDEN_RECOVER_STEPS = 81598164n;
const GOLDEN_RECOVER_BODY = 310;
const GOLDEN_RECOVER_TX = 2227;
const GOLDEN_RECOVER_FEE = 2n;
const GOLDEN_RECOVER_CHANGE = 4999998n;

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

function hex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

function refIdKey(ref: { id?: { toString(): string }; utxoRef?: { id: { toString(): string } } }): string {
  const id = ref.id ?? ref.utxoRef?.id;
  return id!.toString().toLowerCase();
}

function refIndex(ref: { index?: number; utxoRef?: { index: number } }): number {
  return ref.index ?? ref.utxoRef!.index;
}

function txRefKey(ref: { id?: { toString(): string }; index?: number; utxoRef?: { id: { toString(): string }; index: number } }): string {
  return `${refIdKey(ref)}#${refIndex(ref)}`;
}

function headTokensValue(): Value {
  const assets = [
    { name: HYDRA_HEAD_V2_NAME, quantity: 1n },
    ...PARTICIPANTS.map((participant) => ({
      name: participant.toAssetName(),
      quantity: 1n,
    })),
  ];
  return new Value([Value.entry(HEAD_ID_HEX, assets)]);
}

function sumLovelace(utxos: readonly UTxO[]): bigint {
  return utxos.reduce((n, u) => n + u.resolved.value.lovelaces, 0n);
}

function sumValue(utxos: readonly UTxO[]): Value {
  return utxos.reduce((acc, u) => Value.add(acc, u.resolved.value), Value.zero);
}

function headValueFor(l2: readonly UTxO[], overhead: bigint = HEAD_ADA_OVERHEAD): Value {
  return Value.add(Value.add(sumValue(l2), Value.lovelaces(overhead)), headTokensValue());
}

function mkHeadReference(): UTxO {
  return new UTxO({
    utxoRef: HEAD_REF,
    resolved: new TxOut({
      address: Address.testnet(Credential.script(ARTIFACTS.head.script.hash)),
      value: Value.lovelaces(45_862_710n),
      refScript: ARTIFACTS.head.script,
    }),
  });
}

function mkCrsReference(): UTxO {
  return new UTxO({
    utxoRef: CRS_REF,
    resolved: new TxOut({
      address: Address.testnet(Credential.script(ARTIFACTS.crs.script.hash)),
      value: Value.lovelaces(20_000_000n),
      datum: createCRSG2DatumData(DEFAULT_CRS_G2_ITEMS),
      refScript: ARTIFACTS.crs.script,
    }),
  });
}

function mkWalletInput(): UTxO {
  return new UTxO({
    utxoRef: WALLET_INPUT,
    resolved: new TxOut({ address: CHANGE_ADDR, value: Value.lovelaces(5_000_000n) }),
  });
}

function mkL2(): UTxO[] {
  return [
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e1".repeat(32)), index: 0 }),
      resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(2_000_000n) }),
    }),
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e2".repeat(32)), index: 0 }),
      resolved: new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(1_500_000n) }),
    }),
  ];
}

function mkL2Three(): UTxO[] {
  return [
    ...mkL2(),
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e3".repeat(32)), index: 0 }),
      resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(1_000_000n) }),
    }),
  ];
}

function mkSyntheticUtxos(count: number, lovelace: bigint = 1_000_000n): UTxO[] {
  const out: UTxO[] = [];
  for (let i = 0; i < count; i++) {
    out.push(
      new UTxO({
        utxoRef: new TxOutRef({
          id: new Hash32((i + 1).toString(16).padStart(64, "0")),
          index: 0,
        }),
        resolved: new TxOut({
          address: i % 2 === 0 ? USER_ADDR : OTHER_ADDR,
          value: Value.lovelaces(lovelace),
        }),
      }),
    );
  }
  return out;
}

interface ClosedHeadFixture {
  readonly utxo: UTxO;
  readonly datum: ReturnType<typeof closedDatum>;
  readonly datumCbor: Uint8Array;
  readonly accumulator: ReturnType<typeof buildOnChainAccumulator>;
  readonly commitment: Uint8Array;
}

function mkClosedHeadFixture(
  l2: readonly UTxO[],
  inputRef: TxOutRef = HEAD_INPUT,
  deadline: bigint = CONTESTATION_DEADLINE,
  overhead: bigint = HEAD_ADA_OVERHEAD,
): ClosedHeadFixture {
  const accumulator = buildOnChainAccumulator(l2);
  const commitment = new Uint8Array(computeG1CommitmentBytes(accumulator));
  const datum = closedDatum({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 2n,
    contesters: [],
    contestationDeadline: deadline,
    accumulatorCommitment: commitment,
    headAdaOverhead: overhead,
  });
  const datumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 2n,
    contesters: [],
    contestationDeadline: deadline,
    accumulatorCommitment: commitment,
    headAdaOverhead: overhead,
  });
  const utxo = new UTxO({
    utxoRef: inputRef,
    resolved: new TxOut({
      address: hydraHeadAddress("testnet"),
      value: headValueFor(l2, overhead),
      datum,
    }),
  });
  return { utxo, datum, datumCbor, accumulator, commitment };
}

function metadataText(tx: Tx): string | undefined {
  const meta = (tx.auxiliaryData as unknown as {
    metadata?: { metadata?: Record<string, { text?: string }> };
  })?.metadata?.metadata;
  return meta?.[String(HYDRA_METADATA_LABEL)]?.text;
}

function bodyInputKeys(tx: Tx): string[] {
  return tx.body.inputs.map((input) => txRefKey(input as never));
}

function bodyRefInputKeys(tx: Tx): string[] {
  return (tx.body.refInputs ?? []).map((ref) => txRefKey(ref as never));
}

function bodyOutputBuildKeys(outputs: readonly TxOut[]): string[] {
  return outputs.map((out) => out.address.toString());
}

function burnTokenQuantity(mint: Value, assetName: Uint8Array): bigint {
  return mint.get(HEAD_ID_HEX, assetName);
}

const CRS_G2_DATUM_POINTS = crsG2Points(DEFAULT_CRS_G2_ITEMS);

// ---------------------------------------------------------------------------
// 1. Full Fanout: golden datum/redeemer/proof + exUnits, burn, output selection
// ---------------------------------------------------------------------------

test("fanout full: closed datum/redeemer/proof golden, burn head tokens, G1 generator proof, exUnits golden", () => {
  const l2 = mkL2();
  const fixture = mkClosedHeadFixture(l2);
  expect(hex(fixture.datumCbor)).toBe(GOLDEN_FANOUT_CLOSED_DATUM_HEX);

  const result = buildFanoutTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    seedTxIn: SEED,
    utxo: l2,
    headInput: fixture.utxo,
    deadlineSlotNo: DEADLINE_SLOT,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: redeemer/proof CBOR equal golden; exUnits equal golden.
  expect(hex(result.proof)).toBe(GOLDEN_G1_GENERATOR_HEX);
  expect(result.proofIsG1Generator).toBe(true);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_FANOUT_REDEEMER_HEX);
  expect(result.redeemer.constr).toBe(4n);
  expect(result.redeemer.fields.length).toBe(3);
  expect(result.redeemer.fields[0]).toBeInstanceOf(DataI);
  expect((result.redeemer.fields[0] as DataI).int).toBe(2n);
  expect(result.redeemer.fields[1]).toBeInstanceOf(DataB);
  expect(hex((result.redeemer.fields[1] as DataB).bytes)).toBe(GOLDEN_G1_GENERATOR_HEX);
  const decodedRedeemer = dataFromCbor(result.redeemerCbor);
  expect(decodedRedeemer).toBeInstanceOf(DataConstr);
  expect((decodedRedeemer as DataConstr).constr).toBe(4n);

  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_FANOUT_MEM, steps: GOLDEN_FANOUT_STEPS },
    { tag: 1, index: 0, mem: GOLDEN_FANOUT_MINT_MEM, steps: GOLDEN_FANOUT_MINT_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_FANOUT_MEM + GOLDEN_FANOUT_MINT_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_FANOUT_STEPS + GOLDEN_FANOUT_MINT_STEPS);

  expect(result.bodySize).toBe(GOLDEN_FANOUT_BODY);
  expect(result.txSize).toBe(GOLDEN_FANOUT_TX);
  expect(result.fee).toBe(GOLDEN_FANOUT_FEE);
  expect(result.changeLovelaces).toBe(GOLDEN_FANOUT_CHANGE);
  expect(result.numberOfFanoutOutputs).toBe(2n);
  expect(result.fanoutOutputCount).toBe(2);
  expect(result.allToFanoutCount).toBe(2);

  // Outputs: fanned L2 outputs in TxIn order, then change.
  expect(result.tx.body.outputs.length).toBe(3);
  expect(bodyOutputBuildKeys(result.fanoutOutputs)).toEqual([
    USER_ADDR.toString(),
    OTHER_ADDR.toString(),
  ]);
  expect(result.fanoutOutputs[0]!.value.lovelaces).toBe(2_000_000n);
  expect(result.fanoutOutputs[1]!.value.lovelaces).toBe(1_500_000n);
  expect(result.tx.body.outputs[2]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[2]!.value.lovelaces).toBe(GOLDEN_FANOUT_CHANGE);

  // Inputs / reference inputs / validity.
  expect(bodyInputKeys(result.tx)).toContain(HEAD_INPUT.toString());
  expect(bodyInputKeys(result.tx)).toContain(WALLET_INPUT.toString());
  expect(result.headInputIndex).toBe(0);
  expect(bodyRefInputKeys(result.tx)).toEqual(
    expect.arrayContaining([HEAD_REF.toString(), CRS_REF.toString()]),
  );
  expect(result.tx.body.validityIntervalStart).toBe(DEADLINE_SLOT + 1n);
  expect(result.tx.body.ttl).toBeUndefined();
  expect(metadataText(result.tx)).toBe(HYDRA_FANOUT_TX_NAME);
  expect(HYDRA_FANOUT_TX_NAME).toBe("HydraV2/FanoutTx");

  // μHead Burn: all head tokens (ST + participant tokens) negative -1, Burn redeemer.
  expect(result.tx.body.mint).toBeDefined();
  expect(burnTokenQuantity(result.tx.body.mint!, HYDRA_HEAD_V2_NAME)).toBe(-1n);
  for (const participant of PARTICIPANTS) {
    expect(burnTokenQuantity(result.tx.body.mint!, participant.toAssetName())).toBe(-1n);
  }
  expect(result.tx.body.mint!.lovelaces).toBe(0n);
  const mintRedeemer = (result.tx.witnesses.redeemers ?? []).find((r) => r.tag === 1);
  expect(mintRedeemer).toBeDefined();
  expect(mintRedeemer!.index).toBe(0);
  expect(hex(new Uint8Array(dataToCbor(mintRedeemer!.data)))).toBe("d87a80");

  // On-chain pairing identity for the full subset (proof = empty quotient).
  expect(
    checkMembershipPairing(
      fixture.commitment,
      result.proof,
      l2.map((u) => onChainElementFromTxOut(u.resolved)),
      CRS_G2_DATUM_POINTS,
    ),
  ).toBe(true);

  console.log(
    `event=fanout_golden case=full outputs=${result.fanoutOutputCount} proof=${hex(result.proof)} ` +
      `redeemer_bytes=${result.redeemerCbor.length} body_bytes=${result.bodySize} tx_bytes=${result.txSize} ` +
      `fee=${result.fee.toString()} ex_mem=${result.totalExUnitsMem.toString()} ` +
      `ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );
});

// ---------------------------------------------------------------------------
// 2. PartialFanout: Closed -> FanoutProgress (golden datum/redeemer/proof)
// ---------------------------------------------------------------------------

test("partial fanout step 1 (Closed -> FanoutProgress): datum/redeemer/proof golden, reduced head value, exUnits golden", () => {
  const l2 = mkL2();
  const fixture = mkClosedHeadFixture(l2);
  const decodedClosed = decodeClosedDatum(fixture.datum);
  expect(decodedClosed).not.toBeNull();
  const progressDatum = fanoutProgressFromClosed(decodedClosed!);
  expect(progressDatum.accumulatorCommitment).toEqual(fixture.commitment);

  const remainingAccumulator = buildOnChainAccumulator([l2[1]!]);
  const remainingCommitment = new Uint8Array(computeG1CommitmentBytes(remainingAccumulator));

  const result = buildPartialFanoutTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    utxoToDistribute: [l2[0]!],
    headInput: fixture.utxo,
    deadlineSlotNo: DEADLINE_SLOT,
    progressDatum,
    remainingAccumulator,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: datum/redeemer/proof golden; exUnits golden.
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_PARTIAL_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_PARTIAL_REDEEMER_HEX);
  expect(hex(result.remainingAccumulatorCommitment)).toBe(GOLDEN_PARTIAL_PROOF_HEX);
  expect(hex(remainingCommitment)).toBe(GOLDEN_PARTIAL_PROOF_HEX);
  expect(result.remainingIsG1Generator).toBe(false);
  expect(result.remainingAccumulatorSize).toBe(1);

  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_PARTIAL_MEM, steps: GOLDEN_PARTIAL_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_PARTIAL_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_PARTIAL_STEPS);

  expect(result.bodySize).toBe(GOLDEN_PARTIAL_BODY);
  expect(result.txSize).toBe(GOLDEN_PARTIAL_TX);
  expect(result.fee).toBe(GOLDEN_PARTIAL_FEE);
  expect(result.changeLovelaces).toBe(GOLDEN_PARTIAL_CHANGE);
  expect(result.numberOfPartialOutputs).toBe(1n);
  expect(result.distributedOutputCount).toBe(1);
  expect(result.headOutputIndex).toBe(0);
  expect(result.distributedOutputsStartIndex).toBe(1);
  expect(result.redeemer.constr).toBe(5n);
  expect((result.redeemer.fields[0] as DataI).int).toBe(1n);

  // Decoded continuing datum fields.
  const decoded = decodeFanoutProgressDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(hex(decoded!.headId)).toBe(HEAD_ID_HEX);
  expect(decoded!.parties.map((p) => p.vkey)).toEqual(PARTIES.map((p) => p.vkey));
  expect(decoded!.contestationDeadline).toBe(CONTESTATION_DEADLINE);
  expect(hex(decoded!.accumulatorCommitment)).toBe(GOLDEN_PARTIAL_PROOF_HEX);
  expect(decoded!.headAdaOverhead).toBe(HEAD_ADA_OVERHEAD);

  // Outputs: continuing head at 0 with reduced value + tokens; distributed next; change last.
  expect(result.tx.body.outputs.length).toBe(3);
  expect(result.tx.body.outputs[0]!.address.toString()).toBe(hydraHeadAddress("testnet").toString());
  expect(result.tx.body.outputs[0]!.value.lovelaces).toBe(4_500_000n);
  expect(result.headOutputValue.lovelaces).toBe(4_500_000n);
  expect(burnTokenQuantity(result.tx.body.outputs[0]!.value, HYDRA_HEAD_V2_NAME)).toBe(1n);
  for (const participant of PARTICIPANTS) {
    expect(burnTokenQuantity(result.tx.body.outputs[0]!.value, participant.toAssetName())).toBe(1n);
  }
  expect(result.tx.body.outputs[1]!.address.toString()).toBe(USER_ADDR.toString());
  expect(result.tx.body.outputs[1]!.value.lovelaces).toBe(2_000_000n);
  expect(result.tx.body.outputs[2]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[2]!.value.lovelaces).toBe(GOLDEN_PARTIAL_CHANGE);

  expect(result.tx.body.mint).toBeUndefined();
  expect(result.tx.body.validityIntervalStart).toBe(DEADLINE_SLOT + 1n);
  expect(result.tx.body.ttl).toBeUndefined();
  expect(metadataText(result.tx)).toBe(HYDRA_PARTIAL_FANOUT_TX_NAME);
  expect(HYDRA_PARTIAL_FANOUT_TX_NAME).toBe("HydraV2/PartialFanoutTx");
  expect(bodyRefInputKeys(result.tx)).toEqual(
    expect.arrayContaining([HEAD_REF.toString(), CRS_REF.toString()]),
  );

  // On-chain proof identity e(commitment, G2) = e(remainingCommitment, P_S(tau)*G2).
  expect(
    checkMembershipPairing(
      fixture.commitment,
      new Uint8Array(result.remainingAccumulatorCommitment),
      [onChainElementFromTxOut(l2[0]!.resolved)],
      CRS_G2_DATUM_POINTS,
    ),
  ).toBe(true);

  console.log(
    `event=partial_fanout_golden case=closed_to_progress distributed=${result.distributedOutputCount} ` +
      `commitment=${hex(result.remainingAccumulatorCommitment)} body_bytes=${result.bodySize} ` +
      `tx_bytes=${result.txSize} fee=${result.fee.toString()} ex_mem=${result.totalExUnitsMem.toString()} ` +
      `ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );
});

// ---------------------------------------------------------------------------
// 3. PartialFanout: FanoutProgress -> FanoutProgress (second step chain)
// ---------------------------------------------------------------------------

test("partial fanout step 2 (FanoutProgress -> FanoutProgress): accepts progress input datum, reduces value, remains non-last", () => {
  const l2 = mkL2Three();
  const fixture = mkClosedHeadFixture(l2);
  const progress0 = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);

  const remainingAfter1 = buildOnChainAccumulator([l2[1]!, l2[2]!]);
  const step1 = buildPartialFanoutTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    utxoToDistribute: [l2[0]!],
    headInput: fixture.utxo,
    deadlineSlotNo: DEADLINE_SLOT,
    progressDatum: progress0,
    remainingAccumulator: remainingAfter1,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });
  expect(step1.headOutput.value.lovelaces).toBe(5_500_000n);
  expect(step1.remainingAccumulatorSize).toBe(2);

  const progressInput = new UTxO({
    utxoRef: PROGRESS_INPUT,
    resolved: step1.headOutput,
  });
  expect(hex(decodeFanoutProgressDatum(step1.headDatum)!.accumulatorCommitment)).toBe(
    hex(step1.remainingAccumulatorCommitment),
  );

  const remainingAfter2 = buildOnChainAccumulator([l2[2]!]);
  const step2 = buildPartialFanoutTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    utxoToDistribute: [l2[1]!],
    headInput: progressInput,
    deadlineSlotNo: DEADLINE_SLOT,
    progressDatum: progress0, // fields only; commitment comes from remainingAccumulator
    remainingAccumulator: remainingAfter2,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(step2.remainingAccumulatorSize).toBe(1);
  expect(step2.remainingIsG1Generator).toBe(false);
  expect(step2.headOutput.value.lovelaces).toBe(4_000_000n);
  expect(step2.tx.body.outputs.length).toBe(3);
  expect(step2.tx.body.outputs[1]!.address.toString()).toBe(OTHER_ADDR.toString());
  expect(step2.tx.body.outputs[1]!.value.lovelaces).toBe(1_500_000n);
  expect(metadataText(step2.tx)).toBe(HYDRA_PARTIAL_FANOUT_TX_NAME);
  expect(step2.exUnits.length).toBe(1);
  expect(step2.exUnits[0]!.mem > 0n).toBe(true);
  expect(step2.exUnits[0]!.steps > 0n).toBe(true);

  // On-chain pairing against the progress input's commitment and the step-2 subset.
  expect(
    checkMembershipPairing(
      step1.remainingAccumulatorCommitment,
      step2.remainingAccumulatorCommitment,
      [onChainElementFromTxOut(l2[1]!.resolved)],
      CRS_G2_DATUM_POINTS,
    ),
  ).toBe(true);

  console.log(
    `event=partial_fanout_golden case=progress_to_progress distributed=${step2.distributedOutputCount} ` +
      `commitment=${hex(step2.remainingAccumulatorCommitment)} body_bytes=${step2.bodySize} ` +
      `ex_mem=${step2.totalExUnitsMem.toString()} ex_steps=${step2.totalExUnitsSteps.toString()} ok=true`,
  );
});

// ---------------------------------------------------------------------------
// 4. FinalPartialFanout: FanoutProgress -> Final (burn + generator proof)
// ---------------------------------------------------------------------------

test("final partial fanout: redeemer/proof golden, burns head tokens, generator proof, exUnits golden", () => {
  const l2 = mkL2();
  const fixture = mkClosedHeadFixture(l2);
  const progress0 = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);
  const remainingAccumulator = buildOnChainAccumulator([l2[1]!]);

  const step1 = buildPartialFanoutTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    utxoToDistribute: [l2[0]!],
    headInput: fixture.utxo,
    deadlineSlotNo: DEADLINE_SLOT,
    progressDatum: progress0,
    remainingAccumulator,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });
  const progressInput = new UTxO({
    utxoRef: PROGRESS_INPUT,
    resolved: step1.headOutput,
  });
  expect(hex(step1.headDatumCbor)).toBe(GOLDEN_PARTIAL_DATUM_HEX);

  const result = buildFinalPartialFanoutTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    seedTxIn: SEED,
    utxoToDistribute: [l2[1]!],
    remainingAccumulator,
    headInput: progressInput,
    deadlineSlotNo: DEADLINE_SLOT,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: redeemer/proof golden; exUnits golden.
  expect(result.redeemer.constr).toBe(6n);
  expect((result.redeemer.fields[0] as DataI).int).toBe(1n);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_FINAL_REDEEMER_HEX);
  expect(hex(result.proof)).toBe(GOLDEN_G1_GENERATOR_HEX);
  expect(result.proofIsG1Generator).toBe(true);

  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_FINAL_MEM, steps: GOLDEN_FINAL_STEPS },
    { tag: 1, index: 0, mem: GOLDEN_FINAL_MINT_MEM, steps: GOLDEN_FINAL_MINT_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_FINAL_MEM + GOLDEN_FINAL_MINT_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_FINAL_STEPS + GOLDEN_FINAL_MINT_STEPS);

  expect(result.bodySize).toBe(GOLDEN_FINAL_BODY);
  expect(result.txSize).toBe(GOLDEN_FINAL_TX);
  expect(result.fee).toBe(GOLDEN_FINAL_FEE);
  expect(result.changeLovelaces).toBe(GOLDEN_FINAL_CHANGE);
  expect(result.numberOfPartialOutputs).toBe(1n);
  expect(result.distributedOutputCount).toBe(1);

  // No continuing head output: distributed output first, change last.
  expect(result.tx.body.outputs.length).toBe(2);
  expect(result.distributedOutputs.length).toBe(1);
  expect(result.tx.body.outputs[0]!.address.toString()).toBe(OTHER_ADDR.toString());
  expect(result.tx.body.outputs[0]!.value.lovelaces).toBe(1_500_000n);
  expect(result.tx.body.outputs[1]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[1]!.value.lovelaces).toBe(GOLDEN_FINAL_CHANGE);

  expect(result.tx.body.mint).toBeDefined();
  expect(burnTokenQuantity(result.tx.body.mint!, HYDRA_HEAD_V2_NAME)).toBe(-1n);
  for (const participant of PARTICIPANTS) {
    expect(burnTokenQuantity(result.tx.body.mint!, participant.toAssetName())).toBe(-1n);
  }
  expect(result.tx.body.validityIntervalStart).toBe(DEADLINE_SLOT + 1n);
  expect(result.tx.body.ttl).toBeUndefined();
  expect(metadataText(result.tx)).toBe(HYDRA_FINAL_PARTIAL_FANOUT_TX_NAME);
  expect(HYDRA_FINAL_PARTIAL_FANOUT_TX_NAME).toBe("HydraV2/FinalPartialFanoutTx");
  expect(bodyRefInputKeys(result.tx)).toEqual(
    expect.arrayContaining([HEAD_REF.toString(), CRS_REF.toString()]),
  );

  // Consumes the progress datum commitment over exactly {e2}; drains it completely.
  expect(
    checkMembershipPairing(
      new Uint8Array(decodeFanoutProgressDatum(progressInput.resolved.datum as never)!.accumulatorCommitment),
      result.proof,
      [onChainElementFromTxOut(l2[1]!.resolved)],
      CRS_G2_DATUM_POINTS,
    ),
  ).toBe(true);

  console.log(
    `event=final_partial_fanout_golden case=progress_to_final distributed=${result.distributedOutputCount} ` +
      `proof=${hex(result.proof)} redeemer_bytes=${result.redeemerCbor.length} ` +
      `body_bytes=${result.bodySize} tx_bytes=${result.txSize} fee=${result.fee.toString()} ` +
      `ex_mem=${result.totalExUnitsMem.toString()} ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );
});

// ---------------------------------------------------------------------------
// 5. Batch size 29: split helper, boundary golden case, named limit errors
// ---------------------------------------------------------------------------

test("fanout batch limit 29: splitFanoutBatches splits >29 selections in TxIn order", () => {
  expect(FANOUT_BATCH_SIZE).toBe(29);
  expect(DEFAULT_CRS_G2_ITEMS).toBe(30);

  const utxos30 = mkSyntheticUtxos(30);
  const split30 = splitFanoutBatches(utxos30);
  expect(split30.map((b) => b.length)).toEqual([29, 1]);
  expect(split30.flat().map((u) => u.utxoRef.toString())).toEqual(
    [...utxos30].sort((a, b) => UTxO.sort(a, b)).map((u) => u.utxoRef.toString()),
  );

  const utxos60 = mkSyntheticUtxos(60);
  const split60 = splitFanoutBatches(utxos60);
  expect(split60.map((b) => b.length)).toEqual([29, 29, 2]);
  for (const batch of split60) expect(batch.length).toBeLessThanOrEqual(FANOUT_BATCH_SIZE);
  expect(split60.flat().length).toBe(60);

  expect(splitFanoutBatches(mkSyntheticUtxos(29)).map((b) => b.length)).toEqual([29]);
  expect(splitFanoutBatches([])).toEqual([]);

  console.log(
    `event=fanout_batch_split total=60 batches=${split60.length} sizes=${split60.map((b) => b.length).join("+")} limit=${FANOUT_BATCH_SIZE} ok=true`,
  );
});

test("fanout batch limit 29: golden partial fanout at exactly 29 outputs builds with limit respected", () => {
  const l2 = mkSyntheticUtxos(30);
  const sorted = [...l2].sort((a, b) => UTxO.sort(a, b));
  const distribute = sorted.slice(0, 29);
  const remaining = sorted.slice(29);

  const fixture = mkClosedHeadFixture(sorted, new TxOutRef({ id: new Hash32("ff".repeat(32)), index: 0 }));
  const remainingAccumulator = buildOnChainAccumulator(remaining);
  expect(remainingAccumulator.map.size).toBe(1);
  const progressDatum = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);

  const result = buildPartialFanoutTx({
    network: "testnet",
    protocolParams: L1_WIDE_BUDGET,
    genesisInfos: GENESIS,
    headReference: mkHeadReference(),
    crsReference: mkCrsReference(),
    utxoToDistribute: distribute,
    headInput: fixture.utxo,
    deadlineSlotNo: DEADLINE_SLOT,
    progressDatum,
    remainingAccumulator,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(result.distributedOutputCount).toBe(29);
  expect(result.numberOfPartialOutputs).toBe(29n);
  expect(result.remainingAccumulatorSize).toBe(1);
  expect(result.tx.body.outputs.length).toBe(31); // head + 29 distributed + change
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_PARTIAL29_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_PARTIAL29_REDEEMER_HEX);
  expect(hex(result.remainingAccumulatorCommitment)).toBe(GOLDEN_PARTIAL29_PROOF_HEX);
  expect(result.exUnits).toEqual([
    { tag: 0, index: 1, mem: GOLDEN_PARTIAL29_MEM, steps: GOLDEN_PARTIAL29_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_PARTIAL29_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_PARTIAL29_STEPS);
  expect(result.bodySize).toBe(GOLDEN_PARTIAL29_BODY);
  expect(result.txSize).toBe(GOLDEN_PARTIAL29_TX);
  expect(result.fee).toBe(GOLDEN_PARTIAL29_FEE);
  expect(result.changeLovelaces).toBe(GOLDEN_PARTIAL29_CHANGE);
  expect(result.headOutputIndex).toBe(0);
  expect(result.headInputIndex).toBe(1); // wallet "33.." sorts before head "ff.."
  expect(result.tx.body.outputs[0]!.value.lovelaces).toBe(4_000_000n); // 33 ADA - 29 ADA
  expect(result.tx.body.outputs.slice(1, 30).length).toBe(29);

  // On-chain pairing holds for the 29-element subset against 30-element commitment.
  expect(
    checkMembershipPairing(
      fixture.commitment,
      result.remainingAccumulatorCommitment,
      distribute.map((u) => onChainElementFromTxOut(u.resolved)),
      CRS_G2_DATUM_POINTS,
    ),
  ).toBe(true);

  console.log(
    `event=partial_fanout_golden case=limit29 distributed=29 remaining=1 limit=${FANOUT_BATCH_SIZE} ` +
      `commitment=${hex(result.remainingAccumulatorCommitment)} ex_mem=${result.totalExUnitsMem.toString()} ` +
      `ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );
});

test("fanout batch limit 29: >29 distributed outputs throw named-limit FanoutBatchTooLargeError (partial, final, full)", () => {
  const l2 = mkSyntheticUtxos(31);
  const sorted = [...l2].sort((a, b) => UTxO.sort(a, b));
  const distribute30 = sorted.slice(0, 30);

  const fixture = mkClosedHeadFixture(sorted, new TxOutRef({ id: new Hash32("ff".repeat(32)), index: 0 }));
  const progressDatum = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);
  const remainingAcc = buildOnChainAccumulator(sorted.slice(30));

  // PartialFanout: 30 > 29.
  let partialErr: unknown;
  try {
    buildPartialFanoutTx({
      network: "testnet",
      protocolParams: L1_WIDE_BUDGET,
      genesisInfos: GENESIS,
      headReference: mkHeadReference(),
      crsReference: mkCrsReference(),
      utxoToDistribute: distribute30,
      headInput: fixture.utxo,
      deadlineSlotNo: DEADLINE_SLOT,
      progressDatum,
      remainingAccumulator: remainingAcc,
      changeAddress: CHANGE_ADDR,
    });
  } catch (error) {
    partialErr = error;
  }
  expect(partialErr).toBeInstanceOf(FanoutBatchTooLargeError);
  const partialLimitErr = partialErr as FanoutBatchTooLargeError;
  expect(partialLimitErr.name).toBe("FanoutBatchTooLargeError");
  expect(partialLimitErr.kind).toBe("PartialFanout");
  expect(partialLimitErr.requested).toBe(30);
  expect(partialLimitErr.limit).toBe(29);
  expect(partialLimitErr.message).toContain("limit 29");

  // FinalPartialFanout: 30 > 29.
  const progress30Accumulator = buildOnChainAccumulator(distribute30);
  const progressInput = new UTxO({
    utxoRef: PROGRESS_INPUT,
    resolved: new TxOut({
      address: hydraHeadAddress("testnet"),
      value: headValueFor(distribute30),
      datum: fanoutProgressDatum({
        ...progressDatum,
        accumulatorCommitment: computeG1CommitmentBytes(progress30Accumulator),
      }),
    }),
  });
  let finalErr: unknown;
  try {
    buildFinalPartialFanoutTx({
      network: "testnet",
      protocolParams: L1_WIDE_BUDGET,
      genesisInfos: GENESIS,
      headReference: mkHeadReference(),
      crsReference: mkCrsReference(),
      seedTxIn: SEED,
      utxoToDistribute: distribute30,
      remainingAccumulator: progress30Accumulator,
      headInput: progressInput,
      deadlineSlotNo: DEADLINE_SLOT,
      changeAddress: CHANGE_ADDR,
    });
  } catch (error) {
    finalErr = error;
  }
  expect(finalErr).toBeInstanceOf(FanoutBatchTooLargeError);
  const finalLimitErr = finalErr as FanoutBatchTooLargeError;
  expect(finalLimitErr.kind).toBe("FinalPartialFanout");
  expect(finalLimitErr.requested).toBe(30);
  expect(finalLimitErr.limit).toBe(29);

  // Full Fanout: 30 > 29.
  let fullErr: unknown;
  try {
    buildFanoutTx({
      network: "testnet",
      protocolParams: L1_WIDE_BUDGET,
      genesisInfos: GENESIS,
      headReference: mkHeadReference(),
      crsReference: mkCrsReference(),
      seedTxIn: SEED,
      utxo: distribute30,
      headInput: fixture.utxo,
      deadlineSlotNo: DEADLINE_SLOT,
      changeAddress: CHANGE_ADDR,
    });
  } catch (error) {
    fullErr = error;
  }
  expect(fullErr).toBeInstanceOf(FanoutBatchTooLargeError);
  const fullLimitErr = fullErr as FanoutBatchTooLargeError;
  expect(fullLimitErr.kind).toBe("Fanout");
  expect(fullLimitErr.requested).toBe(30);
  expect(fullLimitErr.limit).toBe(29);

  console.log(
    `event=fanout_batch_limit_errors partial_limit=${partialLimitErr.limit} final_limit=${finalLimitErr.limit} ` +
      `full_limit=${fullLimitErr.limit} requested=30 ok=true`,
  );
});

test("partial fanout leaves the accumulator empty -> PartialFanoutLastBatchError (must use FinalPartialFanout)", () => {
  const l2 = mkL2();
  const fixture = mkClosedHeadFixture(l2);
  const progressDatum = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);
  const emptyAccumulator = buildOnChainAccumulator([]);
  expect(computeG1CommitmentBytes(emptyAccumulator)).toEqual(
    new Uint8Array(hexToBytes(GOLDEN_G1_GENERATOR_HEX)),
  );

  expect(() =>
    buildPartialFanoutTx({
      network: "testnet",
      protocolParams: L1_PROTOCOL_PARAMETERS,
      genesisInfos: GENESIS,
      headReference: mkHeadReference(),
      crsReference: mkCrsReference(),
      utxoToDistribute: l2,
      headInput: fixture.utxo,
      deadlineSlotNo: DEADLINE_SLOT,
      progressDatum,
      remainingAccumulator: emptyAccumulator,
      changeAddress: CHANGE_ADDR,
    }),
  ).toThrow(PartialFanoutLastBatchError);

  console.log(`event=partial_fanout_last_batch_reject remaining_size=0 ok=true`);
});

// ---------------------------------------------------------------------------
// 6. Recover: Deposit.Recover n consumes deposit TxIn 0 and recovers commits
// ---------------------------------------------------------------------------

function mkDepositFixture(
  deposited: readonly UTxO[],
  deadline: bigint = CONTESTATION_DEADLINE,
  depositTxIdHex: string = "22".repeat(32),
): { depositInput: UTxO; commits: ReturnType<typeof buildDepositCommits> } {
  const commits = buildDepositCommits(deposited);
  const depositInput = new UTxO({
    utxoRef: new TxOutRef({ id: new Hash32(depositTxIdHex), index: 0 }),
    resolved: new TxOut({
      address: Address.testnet(Credential.script(ARTIFACTS.deposit.script.hash)),
      value: Value.lovelaces(sumLovelace(deposited)),
      datum: depositDatum({ headId: HEAD_ID_BYTES, deadline, commits }),
    }),
  });
  return { depositInput, commits };
}

function buildDepositCommits(deposited: readonly UTxO[]) {
  // Corrected preSerializedOutput: ledger `serialiseData` (definite DataMaps) so
  // `hashPreSerializedCommits` equals the validator's `hashTxOuts` over recovered
  // outputs (slice-16 canonicalDataCbor writes indefinite maps; same trap as 17).
  return deposited.map((utxo) => {
    const preSerializedOutput = new Uint8Array(serialiseDataOnChain(utxo.resolved.toData("v2")));
    const commitData = new DataConstr(0n, [
      new DataConstr(0n, [new DataB(new Uint8Array(utxo.utxoRef.id.toBuffer())), new DataI(BigInt(utxo.utxoRef.index))]),
      new DataB(preSerializedOutput),
    ]);
    return {
      utxoRef: utxo.utxoRef,
      key: utxo.utxoRef.toString(),
      preSerializedOutput,
      commitData,
    };
  });
}

test("recover: Deposit.Recover n redeemer golden, consumes deposit at TxIn 0, emits deposited outputs in TxIn order, exUnits golden", () => {
  const deposited = [
    new UTxO({
      utxoRef: COMMIT_A_REF,
      resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(2_000_000n) }),
    }),
    new UTxO({
      utxoRef: COMMIT_B_REF,
      resolved: new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(1_500_000n) }),
    }),
  ];
  const { depositInput } = mkDepositFixture(deposited);

  // Builder refuses a non-zero deposit output index.
  expect(() =>
    buildRecoverTx({
      network: "testnet",
      protocolParams: L1_PROTOCOL_PARAMETERS,
      genesisInfos: GENESIS,
      depositInput: new UTxO({
        utxoRef: new TxOutRef({ id: depositInput.utxoRef.id, index: 1 }),
        resolved: depositInput.resolved,
      }),
      deposited,
      lowerBoundSlot: DEADLINE_SLOT,
      changeAddress: CHANGE_ADDR,
    }),
  ).toThrow(RecoverTxError);

  const result = buildRecoverTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    depositInput,
    deposited,
    lowerBoundSlot: DEADLINE_SLOT,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: redeemer CBOR golden; exUnits golden.
  expect(result.redeemer.constr).toBe(1n);
  expect((result.redeemer.fields[0] as DataI).int).toBe(2n);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_RECOVER_REDEEMER_HEX);
  expect(hex(recoverRedeemerCbor(2n))).toBe(GOLDEN_RECOVER_REDEEMER_HEX);
  expect(decodeRecoverRedeemer(result.redeemer)).toEqual({ kind: "recover", count: 2n });
  expect(decodeRecoverRedeemer(new DataConstr(0n, []))).toBeNull();

  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_RECOVER_MEM, steps: GOLDEN_RECOVER_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_RECOVER_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_RECOVER_STEPS);

  expect(result.bodySize).toBe(GOLDEN_RECOVER_BODY);
  expect(result.txSize).toBe(GOLDEN_RECOVER_TX);
  expect(result.fee).toBe(GOLDEN_RECOVER_FEE);
  expect(result.changeLovelaces).toBe(GOLDEN_RECOVER_CHANGE);
  expect(result.recoveredCount).toBe(2n);
  expect(result.recoveredOutputCount).toBe(2);
  expect(result.depositInputIndex).toBe(0);
  expect(result.depositOutputIndex).toBe(0);

  // Acceptance 3: consumes the deposit fixture input and emits the deposits as outputs 0..n-1.
  expect(bodyInputKeys(result.tx)).toContain(DEPOSIT_INPUT.toString());
  expect(bodyInputKeys(result.tx)).toContain(WALLET_INPUT.toString());
  expect(result.tx.body.outputs.length).toBe(3); // 2 recovered + change
  expect(bodyOutputBuildKeys(result.recoveredOutputs)).toEqual([
    USER_ADDR.toString(),
    OTHER_ADDR.toString(),
  ]);
  expect(result.recoveredOutputs[0]!.value.lovelaces).toBe(2_000_000n);
  expect(result.recoveredOutputs[1]!.value.lovelaces).toBe(1_500_000n);
  expect(result.tx.body.outputs[2]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[2]!.value.lovelaces).toBe(GOLDEN_RECOVER_CHANGE);
  expect(result.recoveredValue.lovelaces).toBe(3_500_000n);
  expect(result.recoveredValue.lovelaces).toBe(depositInput.resolved.value.lovelaces);

  // Only lower validity bound; no mint; metadata "HydraV2/RecoverTx".
  expect(result.tx.body.validityIntervalStart).toBe(DEADLINE_SLOT);
  expect(result.tx.body.ttl).toBeUndefined();
  expect(result.tx.body.mint).toBeUndefined();
  expect(metadataText(result.tx)).toBe(HYDRA_RECOVER_TX_NAME);
  expect(HYDRA_RECOVER_TX_NAME).toBe("HydraV2/RecoverTx");

  // Witness: v_deposit PlutusV3 script inlined, no reference inputs.
  const inlineV3 = (result.tx.witnesses.plutusV3Scripts ?? []).map((s) =>
    s.hash.toString().toLowerCase(),
  );
  expect(inlineV3).toEqual([ARTIFACTS.deposit.script.hash.toString().toLowerCase()]);
  expect(result.tx.body.refInputs).toBeUndefined();
  const redeemers = result.tx.witnesses.redeemers ?? [];
  expect(redeemers.length).toBe(1);
  expect(redeemers[0]!.tag).toBe(0);
  expect(redeemers[0]!.index).toBe(0); // deposit "22.." sorts before wallet "33.."

  // Recover before the deadline is rejected by v_deposit (D04 DepositPeriodNotReached).
  const notYet = mkDepositFixture(deposited, slotPosix(DEADLINE_SLOT));
  let earlyErr: unknown;
  try {
    buildRecoverTx({
      network: "testnet",
      protocolParams: L1_PROTOCOL_PARAMETERS,
      genesisInfos: GENESIS,
      depositInput: notYet.depositInput,
      deposited,
      lowerBoundSlot: DEADLINE_SLOT,
      utxos: [mkWalletInput()],
      changeAddress: CHANGE_ADDR,
    });
  } catch (error) {
    earlyErr = error;
  }
  expect(earlyErr).toBeInstanceOf(RecoverTxError);
  expect((earlyErr as Error).message).toContain("D04");

  console.log(
    `event=recover_golden recovered=${result.recoveredOutputCount} redeemer_bytes=${result.redeemerCbor.length} ` +
      `body_bytes=${result.bodySize} tx_bytes=${result.txSize} fee=${result.fee.toString()} ` +
      `validity_lower=${result.tx.body.validityIntervalStart!.toString()} ` +
      `ex_mem=${result.totalExUnitsMem.toString()} ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );
});
