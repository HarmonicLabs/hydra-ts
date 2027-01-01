/**
 * Slice 15 acceptance tests: L1 Init tx builder + HeadId.
 *
 * Golden provenance (pinned cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525, hydra-node 2.5.0):
 *  - Open datum layout: `Hydra.Tx.Init.openHeadDatum` -> `Head.Open OpenDatum`
 *    as serialised by PlutusTx `makeIsDataIndexed ''State` + `unstableMakeIsData
 *    ''OpenDatum`; `ContestationPeriod` / `DepositPeriod` are `unstableMakeIsData`
 *    newtypes (encoded `Constr 0 [DataI ms]`, not bare integers); `Party` is
 *    transparent 32-byte `DataB`; `TxOutRef` is `Constr 0 [DataB txId, DataI ix]`.
 *  - Worst-case Closed datum: `worstCaseClosedDatum` (maxBound Word64 version /
 *    snapshotNumber / contestationDeadline / headAdaOverhead, N 28-byte zero
 *    contesters, empty accumulator G1 commitment).
 *  - Mint redeemer: `Hydra.Contract.MintAction.Mint` = `Constr 0 []` = `d87980`.
 *  - Applied μHead policy: `HeadTokens.mkHeadTokenScript` = vendored unapplied
 *    μHead (`contracts/scripts/mHead.plutus`, slice 14) applied to
 *    `PlutusTx.liftCode plcVersion110 (toPlutusTxOutRef seed)`; the lifted
 *    `TxOutRef` is the UPLC `Constr 0 [Const ByteString txId, Const Integer ix]`
 *    term (flat payload 3564 bytes, same size as the 2.5.0 image minting script).
 *  - HeadId / policy id: `blake2b_224(0x03 || policy payload)`.
 *  - HeadSeed: cardano-api `ToJSON TxIn` string `"<txid>#<txIx>"` bytes.
 *  - Scripthashes: `contracts/scripts` vendored artifacts (slice 14).
 *
 * The Init tx is built with buildooor on a synthetic testnet UTxO set using the
 * slice-10 raw protocol parameters (utxoCostPerByte 4310, zero fee/prices from
 * hydra-cluster/config/protocol-parameters.json). Body size, tx size, fee and
 * script exUnits are asserted against the frozen fixture values and emitted as
 * `event=init_tx_build ...` log lines.
 */
import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Credential,
  Hash32,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { Cbor, CborBytes } from "@harmoniclabs/cbor";
import { DataB, DataConstr, dataToCbor } from "@harmoniclabs/plutus-data";
import { bytesToHex, deriveParty, generateSigningKey, hexToBytes } from "../src/crypto/hydraKeys";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import {
  OnChainId,
  assetNameToOnChainId,
  contestationPeriodFromChainMs,
  contestationPeriodToChainMs,
  depositPeriodFromChainMs,
  depositPeriodToChainMs,
  headParametersToChain,
  onChainIdToAssetName,
  partyFromChainData,
  partyToChainData,
  toTxBuilderProtocolParams,
} from "../src/tx/params";
import {
  HYDRA_HEAD_V2_ASSET_NAME,
  HYDRA_INIT_TX_NAME,
  HYDRA_METADATA_LABEL,
  MAX_WORD64,
  buildInitTx,
  emptyAccumulatorCommitment,
  emptyAccumulatorHash,
  hydraHeadAddress,
  initialOpenDatum,
  mintActionMintRedeemer,
  mintActionMintRedeemerCbor,
  worstCaseClosedDatum,
} from "../src/tx/init";
import {
  HeadIdError,
  currencySymbolToHeadId,
  headIdFromSeed,
  headIdToCurrencySymbol,
  headIdToCurrencySymbolData,
  headIdToPolicyId,
  headPolicyId,
  headPolicyIdHex,
  headSeedToTxIn,
  mkHeadId,
  mkHeadTokenScript,
  txInToHeadSeed,
} from "../src/tx/headId";
import {
  hashPlutusV3ScriptPayload,
  hydraScripts,
} from "../src/tx/scriptCatalogue";

const REPO_ROOT = join(import.meta.dir, "..");
const VENDORED_GENESIS_PATH = join(REPO_ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json");

interface CostModelGenesis {
  plutusV3CostModel: number[];
}

const VENDORED_V3_COST_MODEL: number[] = (
  JSON.parse(readFileSync(VENDORED_GENESIS_PATH, "utf8")) as CostModelGenesis
).plutusV3CostModel;
expect(VENDORED_V3_COST_MODEL.length).toBe(297);

/**
 * L1 protocol parameters in the hydra-cluster/config/protocol-parameters.json
 * shape used by slice 10: utxoCostPerByte 4310, txFeeFixed/txFeePerByte 0,
 * execution prices 0, protocolVersion 11.0, vendored Plutus V3 cost model.
 */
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
// Fixture: seed TxOutRef ab..#0, parties alice/bob/zcarol (deterministic Hydra keys)
// ---------------------------------------------------------------------------

const SEED_TX_ID_HEX = "ab".repeat(32);
const SEED_INDEX = 0;
const SEED = new TxOutRef({ id: new Hash32(SEED_TX_ID_HEX), index: SEED_INDEX });
const SEED_TAG: `${string}#${number}` = `${SEED_TX_ID_HEX}#${SEED_INDEX}`;

const ALICE = deriveParty(generateSigningKey("alice"));
const BOB = deriveParty(generateSigningKey("bob"));
const ZCAROL = deriveParty(generateSigningKey("zcarol"));
const PARTIES = [ALICE, BOB, ZCAROL] as const;
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));

const HEAD_PARAMETERS = {
  contestationPeriod: 4n,
  depositPeriod: 3600n * 1_000_000_000_000n, // 3600 s in picoseconds
  parties: PARTIES,
} as const;

// ---------------------------------------------------------------------------
// Frozen golden constants (see provenance header)
// ---------------------------------------------------------------------------

/** Fixture parameters `contestationPeriod = 4s`, `depositPeriod = 3600s` -> datum ms. */
const GOLDEN_CONTESTATION_MS = 4_000n;
const GOLDEN_DEPOSIT_MS = 3_600_000n;

/** `headPolicyId SEED` = blake2b_224(0x03 || applied mHead payload). */
const GOLDEN_HEAD_POLICY_HEX = "a347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f";
const GOLDEN_APPLIED_FLAT_LEN = 3561;
const GOLDEN_APPLIED_PAYLOAD_LEN = 3564;
const GOLDEN_APPLIED_PAYLOAD_SHA256 = "0f51357de22ead0bbf2761b3e51d11c8b0d6d7f5cd62ac8d0bc1ba277ee2c998";

/** Worst-case head min-UTxO computed by Haskell's minUTxOValue rule (4310 * (160 + 526)). */
const GOLDEN_HEAD_ADA_OVERHEAD = 2_956_660n;

/** HeadSeed = Aeson.encode (TxIn ab..#0) = UTF-8 bytes of `"ab...#0"`. */
const GOLDEN_HEAD_SEED_TEXT = `"${SEED_TAG}"`;
const GOLDEN_HEAD_SEED_HEX =
  "2261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162233022";

/** MintAction.Mint redeemer CBOR (`Constr 0 []`). */
const GOLDEN_MINT_REDEEMER_HEX = "d87980";

/** Initial Open datum CBOR (headAdaOverhead = GOLDEN_HEAD_ADA_OVERHEAD). */
const GOLDEN_OPEN_DATUM_HEX =
  "d8799fd8799fd8799f5820abababababababababababababababababababababababababababababababab00ff" +
  "581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f" +
  "9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac4" +
  "5820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c" +
  "5820fcb9b86ded38b02ecdc4f8afcb776f91e5dbc7fc9d41b764235cf838272147eeff" +
  "d8799f190fa0ffd8799f1a0036ee80ff00582034758143d508cf8e757b5298b216d453759175423c5987685c8c043713bebc31" +
  "1a002d1d74ffff";

/** Worst-case Closed datum CBOR used for the min-UTxO measure. */
const GOLDEN_WORST_CASE_CLOSED_DATUM_HEX =
  "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c5820fcb9b86ded38b02ecdc4f8afcb776f91e5dbc7fc9d41b764235cf838272147eeffd8799f190fa0ffd8799f1a0036ee80ff1bffffffffffffffff1bffffffffffffffff9f581c00000000000000000000000000000000000000000000000000000000581c00000000000000000000000000000000000000000000000000000000581c00000000000000000000000000000000000000000000000000000000ff1bffffffffffffffff583097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb1bffffffffffffffffffff";

/** Slice 14 vendored script catalogue (contracts/scripts + contracts/plutus.json). */
const GOLDEN_HEAD_SCRIPT_HASH = "89b3a80b70c0978c01c6123c6b685cda7adb4540e3693e58c207480b";
const GOLDEN_HEAD_SCRIPT_SIZE = 10427;
const GOLDEN_MINTING_SCRIPT_HASH = "3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2";
const GOLDEN_MINTING_SCRIPT_SIZE = 3525;
const GOLDEN_CRS_SCRIPT_HASH = "74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d";
const GOLDEN_CRS_SCRIPT_SIZE = 1515;
const GOLDEN_DEPOSIT_SCRIPT_HASH = "85653fecc2d185c67b90ad223021df0c5c170f20b91628c09e42be83";
const GOLDEN_DEPOSIT_SCRIPT_SIZE = 1861;

/** Measured Init tx build golden values for the synthetic UTxO fixture (reported, not Haskell-sourced). */
const GOLDEN_INIT_BODY_BYTES = 789;
const GOLDEN_INIT_TX_BYTES = 4404;
const GOLDEN_INIT_FEE = 2n;
const GOLDEN_INIT_CHANGE = 52_043_338n;
const GOLDEN_INIT_EX_UNITS_MEM = 1_002_164n;
const GOLDEN_INIT_EX_UNITS_STEPS = 179_058_978n;

function hex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

function utf8(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "utf8"));
}

/** Build the synthetic testnet UTxO fixture: seed 5 ADA + wallet funding 50 ADA. */
function syntheticUtxoSet(): {
  walletAddress: Address;
  seedUtxo: UTxO;
  fundingUtxo: UTxO;
  utxos: UTxO[];
} {
  const walletAddress = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
  const seedUtxo = new UTxO({
    utxoRef: SEED,
    resolved: new TxOut({ address: walletAddress, value: Value.lovelaces(5_000_000n) }),
  });
  const fundingRef = new TxOutRef({ id: new Hash32("cd".repeat(32)), index: 1 });
  const fundingUtxo = new UTxO({
    utxoRef: fundingRef,
    resolved: new TxOut({ address: walletAddress, value: Value.lovelaces(50_000_000n) }),
  });
  return { walletAddress, seedUtxo, fundingUtxo, utxos: [seedUtxo, fundingUtxo] };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("head parameters: Party/OnChainId/period conversions match Haskell units", () => {
  // partyToChain is transparent raw 32-byte vkey DataB, and back.
  const aliceData = partyToChainData(ALICE);
  expect(aliceData).toBeInstanceOf(DataB);
  expect(hex(aliceData.bytes)).toBe(ALICE.vkey);
  expect(partyFromChainData(aliceData).vkey).toBe(ALICE.vkey);

  // OnChainId = verificationKeyHash = blake2b_224(vkey) (28 bytes) = participant asset name.
  for (const participant of PARTICIPANTS) {
    expect(participant.bytes.length).toBe(28);
    expect(hex(onChainIdToAssetName(participant))).toBe(participant.toHex());
    expect(assetNameToOnChainId(participant.toAssetName()).toHex()).toBe(participant.toHex());
  }
  expect(PARTICIPANTS[0]!.toHex()).toBe("b3b7c56c4d7db1c783c813502856a039177991830e52ca370b0f2cb1");

  // ContestationPeriod seconds -> milliseconds, fromChain only positive whole seconds.
  expect(contestationPeriodToChainMs(4n)).toBe(GOLDEN_CONTESTATION_MS);
  expect(contestationPeriodFromChainMs(GOLDEN_CONTESTATION_MS)).toBe(4n);
  expect(() => contestationPeriodFromChainMs(4_500n)).toThrow(RangeError);
  expect(() => contestationPeriodFromChainMs(0n)).toThrow(RangeError);

  // DepositPeriod wire picoseconds -> on-chain ms, truncating sub-millisecond part.
  expect(depositPeriodToChainMs(3600n * 1_000_000_000_000n)).toBe(GOLDEN_DEPOSIT_MS);
  expect(depositPeriodToChainMs(1_999_999_999n)).toBe(1n);
  expect(depositPeriodToChainMs(0n)).toBe(0n);
  expect(depositPeriodFromChainMs(GOLDEN_DEPOSIT_MS)).toBe(3600n * 1_000_000_000_000n);

  const chain = headParametersToChain(HEAD_PARAMETERS);
  expect(chain.contestationPeriodMs).toBe(GOLDEN_CONTESTATION_MS);
  expect(chain.depositPeriodMs).toBe(GOLDEN_DEPOSIT_MS);
  expect(chain.parties.map((p) => hex(p.bytes))).toEqual(PARTIES.map((p) => p.vkey));
});

test("initial Open datum and worst-case Closed datum CBOR equal golden", () => {
  const policyId = headPolicyId(SEED);
  expect(hex(policyId)).toBe(GOLDEN_HEAD_POLICY_HEX);

  // Empty accumulator commitment / hash from slices 07-09 (G1 generator + blake2b_256).
  const commitment = emptyAccumulatorCommitment();
  const accHash = emptyAccumulatorHash();
  expect(hex(commitment)).toBe(
    "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
  );
  expect(commitment.length).toBe(48);
  expect(accHash.length).toBe(32);
  expect(hex(accHash)).toBe("34758143d508cf8e757b5298b216d453759175423c5987685c8c043713bebc31");

  const openDatum = initialOpenDatum({
    seedTxIn: SEED,
    policyId,
    headParameters: HEAD_PARAMETERS,
    headAdaOverhead: GOLDEN_HEAD_ADA_OVERHEAD,
  });
  const openCbor = new Uint8Array(dataToCbor(openDatum));
  expect(hex(openCbor)).toBe(GOLDEN_OPEN_DATUM_HEX);
  expect(openDatum.constr).toBe(0n);
  expect(openDatum.fields.length).toBe(1);

  const closedDatum = worstCaseClosedDatum({
    policyId,
    headParameters: HEAD_PARAMETERS,
    participantCount: PARTICIPANTS.length,
  });
  const closedCbor = new Uint8Array(dataToCbor(closedDatum));
  expect(hex(closedCbor)).toBe(GOLDEN_WORST_CASE_CLOSED_DATUM_HEX);
  expect(closedDatum.constr).toBe(1n);
  expect(closedDatum.fields.length).toBe(1);

  // Wrapped newtype periods (`Constr 0 [DataI ms]`) inside OpenDatum, not bare ints.
  console.log(
    `event=init_datums seed=${SEED_TAG} open_bytes=${openCbor.length} closed_bytes=${closedCbor.length} ` +
      `contestation_ms=${GOLDEN_CONTESTATION_MS.toString()} deposit_ms=${GOLDEN_DEPOSIT_MS.toString()} ` +
      `head_overhead=${GOLDEN_HEAD_ADA_OVERHEAD.toString()} ok=true`,
  );
});

test("Mint redeemer, applied μHead policy CBOR and slice-14 script hashes equal golden", () => {
  const redeemer = mintActionMintRedeemer();
  expect(redeemer).toBeInstanceOf(DataConstr);
  expect(redeemer.constr).toBe(0n);
  expect(redeemer.fields.length).toBe(0);
  expect(hex(mintActionMintRedeemerCbor())).toBe(GOLDEN_MINT_REDEEMER_HEX);

  const scripts = hydraScripts();
  // Slice 14 vendored catalogue hashes and payload sizes.
  expect(scripts.catalogue.headScriptHash).toBe(GOLDEN_HEAD_SCRIPT_HASH);
  expect(scripts.catalogue.headScriptSize).toBe(GOLDEN_HEAD_SCRIPT_SIZE);
  expect(scripts.catalogue.mintingScriptHash).toBe(GOLDEN_MINTING_SCRIPT_HASH);
  expect(scripts.catalogue.mintingScriptSize).toBe(GOLDEN_MINTING_SCRIPT_SIZE);
  expect(scripts.catalogue.crsScriptHash).toBe(GOLDEN_CRS_SCRIPT_HASH);
  expect(scripts.catalogue.crsScriptSize).toBe(GOLDEN_CRS_SCRIPT_SIZE);
  expect(scripts.catalogue.depositScriptHash).toBe(GOLDEN_DEPOSIT_SCRIPT_HASH);
  expect(scripts.catalogue.depositScriptSize).toBe(GOLDEN_DEPOSIT_SCRIPT_SIZE);

  const policy = mkHeadTokenScript(SEED);
  expect(policy.flatProgram.length).toBe(GOLDEN_APPLIED_FLAT_LEN);
  expect(policy.payload.length).toBe(GOLDEN_APPLIED_PAYLOAD_LEN);
  expect(policy.payload[0]).toBe(0x59); // CBOR 2-byte length head `59 0d e9`
  expect(policy.payload[1]).toBe(0x0d);
  expect(policy.payload[2]).toBe(0xe9);
  expect(hex(policy.payload)).toBe(hex(new Uint8Array(Cbor.encode(new CborBytes(policy.flatProgram)))));
  expect(createHash("sha256").update(policy.payload).digest("hex")).toBe(GOLDEN_APPLIED_PAYLOAD_SHA256);
  expect(policy.hashHex).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hex(policy.hash)).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hashPlutusV3ScriptPayload(policy.payload)).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(policy.script.hash.toString().toLowerCase()).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hex(policy.script.bytes)).toBe(hex(policy.flatProgram));
});

test("HeadId / HeadSeed derivation equals golden and round-trips", () => {
  const policyId = headPolicyId(SEED);
  expect(hex(policyId)).toBe(GOLDEN_HEAD_POLICY_HEX);

  // mkHeadId = policy id raw bytes; headIdFromSeed derives it from the seed TxIn.
  const headId = mkHeadId(policyId);
  expect(headId.toHex()).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(headIdFromSeed(SEED).toHex()).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(headPolicyIdHex(SEED)).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hex(headIdToPolicyId(headId))).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hex(headIdToCurrencySymbol(headId))).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(currencySymbolToHeadId(headIdToCurrencySymbol(headId)).toHex()).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(headIdToCurrencySymbol(headId).length).toBe(28);

  const csData = headIdToCurrencySymbolData(headId);
  expect(csData).toBeInstanceOf(DataB);
  expect(hex(csData.bytes)).toBe(GOLDEN_HEAD_POLICY_HEX);

  // HeadSeed is the JSON `"<txid>#<txIx>"` byte string (Aeson.encode TxIn).
  const headSeed = txInToHeadSeed(SEED);
  expect(headSeed.length).toBe(68);
  expect(hex(headSeed)).toBe(GOLDEN_HEAD_SEED_HEX);
  expect(Buffer.from(headSeed).toString("utf8")).toBe(GOLDEN_HEAD_SEED_TEXT);
  expect(headSeedToTxIn(headSeed).toString()).toBe(SEED_TAG);

  // Non-zero index roundtrips through JSON too.
  const otherSeed = new TxOutRef({ id: new Hash32("01".repeat(32)), index: 42 });
  const otherHeadSeed = txInToHeadSeed(otherSeed);
  expect(Buffer.from(otherHeadSeed).toString("utf8")).toBe(`"${"01".repeat(32)}#42"`);
  expect(headSeedToTxIn(otherHeadSeed).toString()).toBe(`${"01".repeat(32)}#42` as `${string}#${number}`);

  expect(() => headSeedToTxIn(utf8("not json"))).toThrow(HeadIdError);
  expect(() => headSeedToTxIn(utf8("\"abcd#0\""))).toThrow(HeadIdError);
  expect(() => headSeedToTxIn(utf8("\"00ff#65536\""))).toThrow(HeadIdError);

  console.log(
    `event=head_id_derived seed=${SEED_TAG} head_id=${GOLDEN_HEAD_POLICY_HEX} ` +
      `head_seed_bytes=${headSeed.length} ok=true`,
  );
});

test("Init tx builds with buildooor on a synthetic UTxO set; body/exUnits golden or reported", () => {
  expect(L1_PROTOCOL_PARAMETERS.utxoCostPerByte).toBe(4310);
  expect(L1_PROTOCOL_PARAMETERS.txFeePerByte).toBe(0);
  expect(L1_PROTOCOL_PARAMETERS.txFeeFixed).toBe(0);

  const builderParams = toTxBuilderProtocolParams(L1_PROTOCOL_PARAMETERS);
  expect(builderParams.utxoCostPerByte).toBe(4310);

  const { walletAddress, seedUtxo, fundingUtxo, utxos } = syntheticUtxoSet();
  const result = buildInitTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headParameters: HEAD_PARAMETERS,
    seedTxIn: SEED,
    participants: PARTICIPANTS,
    utxos,
    changeAddress: walletAddress,
  });

  // Golden datum / redeemer from the built tx.
  expect(hex(result.openDatumCbor)).toBe(GOLDEN_OPEN_DATUM_HEX);
  expect(hex(result.mintRedeemerCbor)).toBe(GOLDEN_MINT_REDEEMER_HEX);
  expect(result.policy.hashHex).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hex(result.policyId)).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(result.headAdaOverhead).toBe(GOLDEN_HEAD_ADA_OVERHEAD);

  // Body / size / fee / change / exUnits measured for the fixture.
  expect(result.bodySize).toBe(GOLDEN_INIT_BODY_BYTES);
  expect(result.txSize).toBe(GOLDEN_INIT_TX_BYTES);
  expect(result.fee).toBe(GOLDEN_INIT_FEE);
  expect(result.changeLovelaces).toBe(GOLDEN_INIT_CHANGE);
  expect(result.exUnits.mem).toBe(GOLDEN_INIT_EX_UNITS_MEM);
  expect(result.exUnits.steps).toBe(GOLDEN_INIT_EX_UNITS_STEPS);
  expect(result.exUnits.mem).toBeGreaterThan(0n);
  expect(result.exUnits.steps).toBeGreaterThan(0n);

  // Inputs spend the seed UTxO and wallet funding UTxO.
  const inputRefs = result.tx.body.inputs.map((u) => u.utxoRef.toString());
  expect(inputRefs).toContain(SEED_TAG);
  expect(inputRefs).toContain(fundingUtxo.utxoRef.toString());

  // Output 0 is the head output at the vHead script address with Open datum inline.
  const headOut = result.tx.body.outputs[0]!;
  expect(result.headOutputIndex).toBe(0);
  expect(headOut.address.toString()).toBe(hydraHeadAddress("testnet").toString());
  expect(headOut.address.paymentCreds.type).toBe(Credential.script(GOLDEN_HEAD_SCRIPT_HASH).type);
  expect((headOut.address.paymentCreds.hash as { toString(): string }).toString().toLowerCase()).toBe(
    GOLDEN_HEAD_SCRIPT_HASH,
  );
  expect(headOut.value.lovelaces).toBe(GOLDEN_HEAD_ADA_OVERHEAD);
  expect(headOut.value.get(GOLDEN_HEAD_POLICY_HEX, utf8(HYDRA_HEAD_V2_ASSET_NAME))).toBe(1n);
  for (const participant of PARTICIPANTS) {
    expect(headOut.value.get(GOLDEN_HEAD_POLICY_HEX, participant.toAssetName())).toBe(1n);
  }
  expect(headOut.datum).toBeInstanceOf(DataConstr);
  expect(hex(new Uint8Array(dataToCbor(headOut.datum as DataConstr)))).toBe(GOLDEN_OPEN_DATUM_HEX);

  // Change output at the requested address, ADA-only (all minted tokens went to the head).
  const changeOut = result.tx.body.outputs[result.tx.body.outputs.length - 1]!;
  expect(changeOut.address.toString()).toBe(walletAddress.toString());
  expect(changeOut.value.lovelaces).toBe(GOLDEN_INIT_CHANGE);
  expect(changeOut.value.map.length).toBe(1); // ADA only
  expect(changeOut.value.map[0]!.policy).toBe("");

  // Minted value is exactly μHead policy -> ST + participant tokens each qty 1.
  const mint = result.tx.body.mint;
  expect(mint).toBeDefined();
  expect(mint!.get(GOLDEN_HEAD_POLICY_HEX, utf8(HYDRA_HEAD_V2_ASSET_NAME))).toBe(1n);
  for (const participant of PARTICIPANTS) {
    expect(mint!.get(GOLDEN_HEAD_POLICY_HEX, participant.toAssetName())).toBe(1n);
  }
  expect(mint!.map.filter((entry) => entry.policy !== "").length).toBe(1);

  // Inline μHead witness + Mint redeemer exUnits.
  const plutusV3Scripts = result.tx.witnesses.plutusV3Scripts ?? [];
  expect(plutusV3Scripts.length).toBe(1);
  expect(plutusV3Scripts[0]!.hash.toString().toLowerCase()).toBe(GOLDEN_HEAD_POLICY_HEX);
  const redeemers = result.tx.witnesses.redeemers ?? [];
  expect(redeemers.length).toBe(1);
  expect(redeemers[0]!.tag).toBe(1); // TxRedeemerTag.Mint
  expect(redeemers[0]!.index).toBe(0);
  expect(redeemers[0]!.data).toBeInstanceOf(DataConstr);
  expect((redeemers[0]!.data as DataConstr).constr).toBe(0n);
  expect((redeemers[0]!.data as DataConstr).fields.length).toBe(0);
  expect(redeemers[0]!.execUnits.mem).toBe(GOLDEN_INIT_EX_UNITS_MEM);
  expect(redeemers[0]!.execUnits.cpu).toBe(GOLDEN_INIT_EX_UNITS_STEPS);

  // Metadata label 55555 = "HydraV2/InitTx" and its aux data hash is present.
  const meta = (result.tx.auxiliaryData as unknown as { metadata?: { metadata?: Record<string, { text?: string }> } } | undefined)
    ?.metadata?.metadata;
  expect(HYDRA_METADATA_LABEL).toBe(55555);
  expect(HYDRA_INIT_TX_NAME).toBe("HydraV2/InitTx");
  expect(meta?.["55555"]?.text).toBe("HydraV2/InitTx");
  expect(result.tx.body.auxDataHash?.toString()).toBe("7b1c174e713cf2e46f1822f31f6ba1bbc0827f402eab3b8598601709c986be94");

  expect(MAX_WORD64).toBe(18446744073709551615n);
  expect(result.policy.script.hash.toString().toLowerCase()).toBe(GOLDEN_HEAD_POLICY_HEX);
  expect(hex(hexToBytes(GOLDEN_HEAD_POLICY_HEX))).toBe(GOLDEN_HEAD_POLICY_HEX);
});

