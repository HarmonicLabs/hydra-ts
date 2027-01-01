/**
 * Slice 18 — Close + Contest L1 tx builders.
 *
 * Acceptance coverage:
 *  1. frozen datum/redeemer CBOR equal golden and script exUnits equal golden
 *     for CloseInitial/CloseAny/CloseUnused/CloseUsed and ContestUnused/ContestUsed;
 *  2. a contest snapshot number not strictly newer than the closed datum fails
 *     with the named `ContestTooOldSnapshotError` (`TooOldSnapshot`);
 *  3. close txs build with buildooor on a synthetic fixture UTxO set and the
 *     compiled νHead script evaluates them (builder throws on any script failure).
 *
 * Golden provenance (pinned cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525, hydra-node 2.5.0):
 *  - `Hydra.Contract.HeadState`: `Input` `makeIsDataIndexed` Close=2, Contest=3;
 *    `CloseRedeemer` indexed CloseInitial=0, CloseAny=1, CloseUnused=2, CloseUsed=3;
 *    `ContestRedeemer` indexed ContestUnused=0, ContestUsed=1; both signature-bearing
 *    cases carry `[signature, accumulatorHash, appliedAccumulatorHash,
 *    decommitOutputsHash, commitOutputsHash]`; `ClosedDatum` field order `[headId,
 *    parties, contestationPeriod, depositPeriod, version, snapshotNumber,
 *    contesters, contestationDeadline, accumulatorCommitment, headAdaOverhead]`
 *    under `State.Closed = Constr 1`.
 *  - `Hydra.Tx.Close.closeTx`: contested datum `contestationDeadline = upper slot
 *    POSIX time + contestationPeriod`, `headAdaOverhead = head lovelace -
 *    lovelace(utxoInHead)`, redeemer kind from `pendingActionApplied` (version)
 *    and `IncrementalAction`, validity `[startSlot, endSlot]`, metadata
 *    `"HydraV2/CloseTx"`.
 *  - `Hydra.Tx.Contest.contestTx`: closed datum carried (parties, deposit period,
 *    head id, overhead), contester = signer PubKeyHash prefixed to closed
 *    contesters, deadline pushed unless the last party slot is filled, commitment
 *    from `accumulatorInHead openVersion snapshot`, metadata `"HydraV2/ContestTx"`.
 *  - ExUnits are the builder's CEK evaluation of the vendored νHead script on the
 *    fixture context; the fixture chooses validity slots inside the contestation
 *    period (`[12342, 12345]` = 3s <= 4s) and contest slot 12346 <= closed deadline.
 *
 * Like slices 15/16/17 there is no Haskell hydra-tx binary in the pinned image, so
 * the CBOR goldens pin the Haskell layout produced by the canonical Plutus Data
 * encoder (frozen here, verified by structural decode assertions) and exUnits are
 * frozen from the script evaluation; each build logs one
 * `event=close_tx_build ...` / `event=contest_tx_build ...` line.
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
import { DataConstr, DataI, dataFromCbor, dataToCbor } from "@harmoniclabs/plutus-data";
import { normalizedGenesisInfos, slotToPOSIX, type GenesisInfos } from "@harmoniclabs/buildooor";
import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
} from "../src/crypto/hydraKeys";
import { signSnapshot } from "../src/crypto/snapshotSignature";
import { loadCRS, type CRS } from "../src/accumulator/crs";
import {
  buildFromUTxO,
  computeG1CommitmentBytes,
  getAccumulatorHash,
} from "../src/accumulator/accumulator";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import { OnChainId } from "../src/tx/params";
import { emptyAccumulatorCommitment, headTokenEntry, hydraHeadAddress } from "../src/tx/init";
import { incrementHeadDatum } from "../src/tx/increment";
import { hydraScriptArtifacts } from "../src/tx/scriptCatalogue";
import { HeadId } from "../src/wire/headTypes";
import { snapshot, type Snapshot } from "../src/wire/snapshot";
import {
  HYDRA_CLOSE_TX_NAME,
  buildCloseTx,
  closeRedeemerCbor,
  closedDatum,
  closedDatumCbor,
  decodeClosedDatum,
} from "../src/tx/close";
import {
  CONTEST_TOO_OLD_SNAPSHOT,
  ContestTooOldSnapshotError,
  HYDRA_CONTEST_TX_NAME,
  buildContestTx,
  contestRedeemerCbor,
} from "../src/tx/contest";
import { commitOutputsHash, decommitOutputsHash } from "../src/crypto/snapshotSignature";

// ---------------------------------------------------------------------------
// Protocol params fixture (same L1 shape as slice 10/15/16/17).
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
// Deterministic fixture
// ---------------------------------------------------------------------------

// Validity slot -> POSIX mapping used by buildooor's script context (explicit so
// the close datum deadline equals the on-chain makeContestationDeadline value).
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

const HEAD_ID_HEX = "a347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f";
const HEAD_ID_BYTES = hexToBytes(HEAD_ID_HEX);
const POLICY_TOK_HEX = "44".repeat(28);
const ASSET_NAME_TOK = new Uint8Array(Buffer.from("TOK", "utf8"));
const POLICY_LT_HEX = "55".repeat(28);
const ASSET_NAME_LT = new Uint8Array(Buffer.from("LT", "utf8"));

const SEED = new TxOutRef({ id: new Hash32("ab".repeat(32)), index: 0 });
const HEAD_INPUT = new TxOutRef({ id: new Hash32("11".repeat(32)), index: 0 });
const DEPOSIT_INPUT = new TxOutRef({ id: new Hash32("22".repeat(32)), index: 0 });
const WALLET_INPUT = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });
const HEAD_REF = new TxOutRef({ id: new Hash32("0a".repeat(32)), index: 0 });
const COMMIT_A_REF = new TxOutRef({ id: new Hash32("c1".repeat(32)), index: 0 });
const COMMIT_B_REF = new TxOutRef({ id: new Hash32("c2".repeat(32)), index: 1 });

const PARTY_KEYS = [
  { signingKey: generateSigningKey("alice"), seed: "alice" },
  { signingKey: generateSigningKey("bob"), seed: "bob" },
  { signingKey: generateSigningKey("zcarol-17"), seed: "zcarol-17" },
];
const PARTIES = PARTY_KEYS.map((entry) => deriveParty(entry.signingKey));
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));

const HEAD_PARAMETERS = {
  contestationPeriod: 4n,
  depositPeriod: 3600n * 1_000_000_000_000n,
  parties: PARTIES,
} as const;

const LOWER_SLOT = 12_342n;
const UPPER_SLOT = 12_345n;
const CONTEST_SLOT = 12_346n;
const HEAD_ADA_OVERHEAD = 2_000_000n;
const INITIAL_OVERHEAD = 3_000_000n;

// Frozen goldens (pinned Haskell layout; see header provenance).
const GOLDEN_CLOSE_ANY_DATUM_HEX = "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff0102801b00000174882aee485830af8f5c589997170f20c3c862cfd1fc62fdb1eef1e2013a2b5d040d37729d0f6536e8acf096e35f4bc23c472bbfdabf171a001e8480ffff";
const GOLDEN_CLOSE_ANY_REDEEMER_HEX = "d87b9fd87a9f9f5840f6ee8141c72ebea9d0a73b0a4ce053b54fd026ed411ad5a045773b1309ed25edcf43102cf3810759620f30d50d698f244064ea202d8ab731437a6dd709d09c005840ccb534df9d003fbdf4644abc008c0306ef64d1468378d598d7be7571eb78639089aae2e3f45bdbd230dd75074926c5e23c5cfc2443f0375754cf89cc9bbed203584019e7132487ba1d908c397030ee13d52940f6e0337d78aed633d0e5f2d5ac5da67a4de93e89b725bba214c1a325a2171a9ed357ef1ffca32fad89ad0c2846c00cff5820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a3615225820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a3615225820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85558205df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456ffff";
const GOLDEN_CLOSE_ANY_MEM = 1937685n;
const GOLDEN_CLOSE_ANY_STEPS = 1146483502n;
const GOLDEN_CLOSE_ANY_BODY = 751;
const GOLDEN_CLOSE_ANY_TX = 1139;
const GOLDEN_CLOSE_ANY_FEE = 2n;
const GOLDEN_CLOSE_ANY_CHANGE = 4999998n;
const GOLDEN_CLOSE_ANY_DEADLINE = 1600012349000n;

const GOLDEN_CLOSE_UNUSED_DATUM_HEX = "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff0203801b00000174882aee485830af8f5c589997170f20c3c862cfd1fc62fdb1eef1e2013a2b5d040d37729d0f6536e8acf096e35f4bc23c472bbfdabf171a001e8480ffff";
const GOLDEN_CLOSE_UNUSED_REDEEMER_HEX = "d87b9fd87b9f9f5840add0f67867d3afd36fa789b4c866ec0720a7b6a16e400b6df47d756edef9bcf6175e67da0fd361e2dbc39bab8c6e8b9a2df0284e31a921aca6558e277b58e4035840b2b9aef2ce8e53a0e21b876d5c5b0515151d7fd6f46c5504059eb0a44bef38eeb64678b460b17cdc67143b84d533b80cc1ac6b5c14e1ff80e4498e2c6776dd0658409e26322929900dc28b55f814af1e74865245a0576ca4d4273cc845512da51f6048817ef1bda6682a57347c84f9275e796cd8355cad67ca33392e93759fbd3703ff5820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a36152258205eef20e8f5181907e2d90f1d80b04f722e348f885db6e53ab46dd6bc0f84c9c35820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855582023568ba113a983eb039564fd8d4e1378a4586a4191a875794c34b9254821474bffff";
const GOLDEN_CLOSE_UNUSED_MEM = 1841870n;
const GOLDEN_CLOSE_UNUSED_STEPS = 1075985025n;
const GOLDEN_CLOSE_UNUSED_BODY = 751;
const GOLDEN_CLOSE_UNUSED_TX = 1139;
const GOLDEN_CLOSE_UNUSED_FEE = 2n;
const GOLDEN_CLOSE_UNUSED_OVERHEAD = 2000000n;

const GOLDEN_CLOSE_USED_DATUM_HEX = "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff0203801b00000174882aee485830a283f4cb9c7bdeab5b83433185b29e1fac879cdb5d9ccb3fbb0180b663632db073866b969ccfc6b16eb39274b6d776291a001e8480ffff";
const GOLDEN_CLOSE_USED_REDEEMER_HEX = "d87b9fd87c9f9f584086be53357c710aa6b4d36fc247044db131c0345db405b0af58843a7c4f03a18ce68286189572d04a18fe98140ba107808abf1fcceea732bce19573e8babd170f5840418453af8a1ca63842ab7aa3e595e3bc41dd81b78dcd3721361c26f900eb116a57ec28461620824c0f6bee8c3b5dfff54c294896958481a2c2efa5b221e5cd0f5840b72db79496e6283797b50fd74c31cfb6817dfe4e8006f01181d677bbff30776f9422cc18f325dfc18c40560063ff2bdec2c7ba6016d77aa22c7ec698be176109ff5820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a36152258205eef20e8f5181907e2d90f1d80b04f722e348f885db6e53ab46dd6bc0f84c9c35820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855582023568ba113a983eb039564fd8d4e1378a4586a4191a875794c34b9254821474bffff";
const GOLDEN_CLOSE_USED_MEM = 1842272n;
const GOLDEN_CLOSE_USED_STEPS = 1076150233n;
const GOLDEN_CLOSE_USED_BODY = 751;
const GOLDEN_CLOSE_USED_TX = 1139;
const GOLDEN_CLOSE_USED_FEE = 2n;
const GOLDEN_CLOSE_USED_OVERHEAD = 2000000n;

const GOLDEN_CLOSE_INIT_DATUM_HEX = "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff0000801b00000174882aee48583097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb1a002dc6c0ffff";
const GOLDEN_CLOSE_INIT_REDEEMER_HEX = "d87b9fd87980ff";
const GOLDEN_CLOSE_INIT_MEM = 1773362n;
const GOLDEN_CLOSE_INIT_STEPS = 850776972n;
const GOLDEN_CLOSE_INIT_BODY = 751;
const GOLDEN_CLOSE_INIT_TX = 802;
const GOLDEN_CLOSE_INIT_FEE = 2n;
const GOLDEN_CLOSE_INIT_OVERHEAD = 3000000n;

const GOLDEN_CONTEST_UNUSED_DATUM_HEX = "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff01039f581cb3b7c56c4d7db1c783c813502856a039177991830e52ca370b0f2cb1ff1b00000174882afde85830af8f5c589997170f20c3c862cfd1fc62fdb1eef1e2013a2b5d040d37729d0f6536e8acf096e35f4bc23c472bbfdabf171a001e8480ffff";
const GOLDEN_CONTEST_UNUSED_REDEEMER_HEX = "d87c9fd8799f9f58401bed34c1fbad882f0e32175382136120da373131bfe21affe42834687caab432a1b219022909d536e0d8b2e8176d43075ea33d83e908b3146ee774c53cc6e50c58401d78ea60b9c27f724c8db36eb979eaee03d5b21b1a65cb03cc84f1946705ab2e00547af2990acd97062169147d6fbbdc35c6550994655fd215591171688f3c0158401814ca626d51027c875e680f73e069cee383b33ca723e249a92f8e33259e0b36427b8824a1f3ead2b1b688d53de7e01b233dad2c4fe732582c7838e19545230eff5820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a3615225820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a3615225820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85558205df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456ffff";
const GOLDEN_CONTEST_UNUSED_MEM = 2203711n;
const GOLDEN_CONTEST_UNUSED_STEPS = 1353715335n;
const GOLDEN_CONTEST_UNUSED_BODY = 779;
const GOLDEN_CONTEST_UNUSED_TX = 1169;
const GOLDEN_CONTEST_UNUSED_FEE = 2n;
const GOLDEN_CONTEST_UNUSED_DEADLINE = 1600012353000n;

const GOLDEN_CONTEST_USED_DATUM_HEX = "d87a9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256cffd8799f190fa0ffd8799f1a0036ee80ff02059f581ce5480f9d7fc2288ddb417587590a26c75a70e52ba75722450e2b1989581cb3b7c56c4d7db1c783c813502856a039177991830e52ca370b0f2cb1ff1b00000174882aee485830a283f4cb9c7bdeab5b83433185b29e1fac879cdb5d9ccb3fbb0180b663632db073866b969ccfc6b16eb39274b6d776291a001e8480ffff";
const GOLDEN_CONTEST_USED_REDEEMER_HEX = "d87c9fd87a9f9f5840328563aac8069513d65ffdc4140fbbd449382b2f5ebf47ffdacd14307925e1bd6aec7048d07d95a8164e6bde2096b2584ff6e5834cf01d4ec99ce637573b610e58404ff63341c33c6399878141509be9cec00d0fbb77c11f6717a9ed9166b5e023708a00a35e5056dd8d41a14fbd387ea2e5a2726e98e432f486d69c67606383c902ff5820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a36152258205eef20e8f5181907e2d90f1d80b04f722e348f885db6e53ab46dd6bc0f84c9c35820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855582023568ba113a983eb039564fd8d4e1378a4586a4191a875794c34b9254821474bffff";
const GOLDEN_CONTEST_USED_MEM = 2112567n;
const GOLDEN_CONTEST_USED_STEPS = 1267237212n;
const GOLDEN_CONTEST_USED_BODY = 708;
const GOLDEN_CONTEST_USED_TX = 1032;
const GOLDEN_CONTEST_USED_FEE = 2n;
const GOLDEN_CONTEST_USED_DEADLINE = 1600012349000n;
const GOLDEN_CONTEST_USED_CLOSED = 1600012349000n;

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

function hex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

function headTokensValue(
  headPolicyHex: string,
  participants: readonly OnChainId[] = PARTICIPANTS,
): Value {
  return new Value([headTokenEntry(headPolicyHex, participants)]);
}

function mkWalletInput(): UTxO {
  return new UTxO({
    utxoRef: WALLET_INPUT,
    resolved: new TxOut({ address: CHANGE_ADDR, value: Value.lovelaces(5_000_000n) }),
  });
}

function mkHeadReference(): UTxO {
  const artifacts = hydraScriptArtifacts();
  return new UTxO({
    utxoRef: HEAD_REF,
    resolved: new TxOut({
      address: Address.testnet(Credential.script(artifacts.head.script.hash)),
      value: Value.lovelaces(45_862_710n),
      refScript: artifacts.head.script,
    }),
  });
}

function mkL2Utxos(): UTxO[] {
  return [
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e1".repeat(32)), index: 0 }),
      resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(2_000_000n) }),
    }),
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e2".repeat(32)), index: 0 }),
      resolved: new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(1_000_000n) }),
    }),
  ];
}

function mkCommitUtxos(): UTxO[] {
  const a = new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(1_500_000n) });
  const b = new TxOut({
    address: USER_ADDR,
    value: Value.add(
      Value.lovelaces(1_234_567n),
      Value.singleAsset(POLICY_TOK_HEX, ASSET_NAME_TOK, 2n),
    ),
    datum: new DataConstr(0n, [new DataI(7n)]),
  });
  return [
    new UTxO({ utxoRef: COMMIT_A_REF, resolved: a }),
    new UTxO({ utxoRef: COMMIT_B_REF, resolved: b }),
  ];
}

function sumLovelace(utxos: readonly UTxO[]): bigint {
  return utxos.reduce((n, u) => n + u.resolved.value.lovelaces, 0n);
}

function mkOpenHeadInput(
  openVersion: bigint,
  accumulatorHash: Uint8Array,
  overhead: bigint,
  lovelace: bigint,
): UTxO {
  const datum = incrementHeadDatum({
    seedTxIn: SEED,
    policyId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    version: openVersion,
    accumulatorHash,
    headAdaOverhead: overhead,
  });
  return new UTxO({
    utxoRef: HEAD_INPUT,
    resolved: new TxOut({
      address: hydraHeadAddress("testnet"),
      value: Value.add(
        Value.add(headTokensValue(HEAD_ID_HEX), Value.lovelaces(lovelace)),
        Value.singleAsset(POLICY_LT_HEX, ASSET_NAME_LT, 5n),
      ),
      datum,
    }),
  });
}

function mkClosedHeadInput(
  closedCbor: Uint8Array,
  value: Value,
): UTxO {
  return new UTxO({
    utxoRef: HEAD_INPUT,
    resolved: new TxOut({
      address: hydraHeadAddress("testnet"),
      value,
      datum: dataFromCbor(closedCbor) as DataConstr,
    }),
  });
}

/** Sign a snapshot with the given party keys in parties order. */
function signWithParties(
  snap: Snapshot,
  crs: CRS,
  keys: readonly { signingKey: import("../src/crypto/hydraKeys").HydraSigningKey }[] = PARTY_KEYS,
): Uint8Array[] {
  return keys.map(({ signingKey }) => signSnapshot(signingKey, snap, crs));
}

function metadataText(tx: Tx): string | undefined {
  const meta = (tx.auxiliaryData as unknown as {
    metadata?: { metadata?: Record<string, { text?: string }> };
  })?.metadata?.metadata;
  return meta?.["55555"]?.text;
}

const crs = loadCRS();
const headReference = mkHeadReference();

// ---------------------------------------------------------------------------
// 1. Close — CloseAny (confirmed snapshot at open version, nothing pending)
// ---------------------------------------------------------------------------

test("close Any: datum/redeemer golden, closed head datum fields, exUnits equal golden", () => {
  const snap = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 1n,
    number: 2n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: null,
  });
  const signatures = signWithParties(snap, crs);
  const headInput = mkOpenHeadInput(
    1n,
    getAccumulatorHash(snap.accumulator, crs),
    HEAD_ADA_OVERHEAD,
    5_000_000n,
  );
  const expectedAccumulatorCommitment = computeG1CommitmentBytes(snap.accumulator, crs);
  const expectedDeadline = slotPosix(UPPER_SLOT) + 4_000n;
  expect(expectedDeadline).toBe(GOLDEN_CLOSE_ANY_DEADLINE);

  const expectedDatumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 2n,
    contesters: [],
    contestationDeadline: expectedDeadline,
    accumulatorCommitment: expectedAccumulatorCommitment,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_CLOSE_ANY_DATUM_HEX);

  const expectedRedeemerCbor = closeRedeemerCbor("CloseAny", {
    signatures,
    accumulatorHash: getAccumulatorHash(snap.accumulator, crs),
    appliedAccumulatorHash: getAccumulatorHash(snap.appliedAccumulator, crs),
    decommitOutputsHash: decommitOutputsHash(snap.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snap.utxoToCommit, snap.depositTxId),
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_CLOSE_ANY_REDEEMER_HEX);

  const result = buildCloseTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference,
    headId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    openVersion: 1n,
    confirmedSnapshot: { kind: "ConfirmedSnapshot", snapshot: snap, signatures: { signatures } },
    incrementalAction: "NoThing",
    headInput,
    validityLowerSlot: LOWER_SLOT,
    validityUpperSlot: UPPER_SLOT,
    validityUpperPosixMs: slotPosix(UPPER_SLOT),
    participantSigner: PARTICIPANTS[0]!.bytes,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: datum/redeemer CBOR equal golden.
  expect(result.redeemerKind).toBe("CloseAny");
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_CLOSE_ANY_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_CLOSE_ANY_REDEEMER_HEX);
  expect(result.snapshotNumber).toBe(2n);
  expect(result.headAdaOverhead).toBe(HEAD_ADA_OVERHEAD);
  expect(result.contestationDeadline).toBe(GOLDEN_CLOSE_ANY_DEADLINE);

  // Decoded closed datum field assertions.
  const decoded = decodeClosedDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(hex(decoded!.headId)).toBe(HEAD_ID_HEX);
  expect(decoded!.parties.map((p) => p.vkey)).toEqual(PARTIES.map((p) => p.vkey));
  expect(decoded!.contestationPeriodMs).toBe(4_000n);
  expect(decoded!.depositPeriodMs).toBe(3_600_000n);
  expect(decoded!.version).toBe(1n);
  expect(decoded!.snapshotNumber).toBe(2n);
  expect(decoded!.contesters).toEqual([]);
  expect(decoded!.contestationDeadline).toBe(GOLDEN_CLOSE_ANY_DEADLINE);
  expect(hex(decoded!.accumulatorCommitment)).toBe(hex(expectedAccumulatorCommitment));
  expect(decoded!.headAdaOverhead).toBe(HEAD_ADA_OVERHEAD);

  // Tx body invariants.
  const inputRefs = result.tx.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`);
  expect(inputRefs).toContain(HEAD_INPUT.toString());
  expect(inputRefs).toContain(WALLET_INPUT.toString());
  expect(result.headInputIndex).toBe(0);
  expect(
    (result.tx.body.refInputs ?? []).map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`),
  ).toEqual([HEAD_REF.toString()]);
  expect(result.tx.body.ttl).toBe(UPPER_SLOT);
  expect(result.tx.body.validityIntervalStart).toBe(LOWER_SLOT);
  expect(result.tx.body.requiredSigners?.map((h) => h.toString().toLowerCase())).toEqual([
    PARTICIPANTS[0]!.toHex(),
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_CLOSE_ANY_FEE);
  expect(result.tx.body.outputs.length).toBe(2);
  expect(result.tx.body.outputs[0]!.address.toString()).toBe(headInput.resolved.address.toString());
  expect(result.tx.body.outputs[0]!.value.toJson()).toEqual(headInput.resolved.value.toJson());
  expect(result.tx.body.outputs[1]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[1]!.value.lovelaces).toBe(GOLDEN_CLOSE_ANY_CHANGE);
  expect(metadataText(result.tx)).toBe(HYDRA_CLOSE_TX_NAME);
  expect(HYDRA_CLOSE_TX_NAME).toBe("HydraV2/CloseTx");

  // Redeemer and exUnits equal golden.
  const redeemers = result.tx.witnesses.redeemers ?? [];
  expect(redeemers.length).toBe(1);
  expect(redeemers[0]!.tag).toBe(0);
  expect(redeemers[0]!.index).toBe(0);
  expect(hex(new Uint8Array(dataToCbor(redeemers[0]!.data as DataConstr)))).toBe(
    GOLDEN_CLOSE_ANY_REDEEMER_HEX,
  );
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_CLOSE_ANY_MEM, steps: GOLDEN_CLOSE_ANY_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_CLOSE_ANY_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_CLOSE_ANY_STEPS);

  // Acceptance 3: sizes match golden and round-trip decodes.
  expect(result.bodySize).toBe(GOLDEN_CLOSE_ANY_BODY);
  expect(result.txSize).toBe(GOLDEN_CLOSE_ANY_TX);
  const decodedTx = Tx.fromCbor(result.txBytes);
  expect(decodedTx.body.hash.toString().toLowerCase()).toBe(
    result.tx.body.hash.toString().toLowerCase(),
  );
  expect(decodedTx.body.outputs.length).toBe(2);

  console.log(
    `event=close_contest_golden case=CloseAny datum_bytes=${result.headDatumCbor.length} ` +
      `redeemer_bytes=${result.redeemerCbor.length} body_bytes=${result.bodySize} tx_bytes=${result.txSize} ` +
      `fee=${result.fee.toString()} deadline=${result.contestationDeadline.toString()} ` +
      `ex_mem=${result.totalExUnitsMem.toString()} ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
  );
});

// ---------------------------------------------------------------------------
// 2. Close — CloseUnused (pending commit not landed yet, incrementalAction ToCommit)
// ---------------------------------------------------------------------------

test("close Unused: redeemer constructor, accumulator commitment, exUnits equal golden", () => {
  const committed = mkCommitUtxos();
  const snap = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 2n,
    number: 3n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: committed,
    depositTxId: new Uint8Array(DEPOSIT_INPUT.id.toBuffer()),
    utxoToDecommit: null,
  });
  const signatures = signWithParties(snap, crs);
  const headInput = mkOpenHeadInput(
    2n,
    getAccumulatorHash(snap.accumulator, crs),
    HEAD_ADA_OVERHEAD,
    5_000_000n,
  );

  // Not applied: utxoInHead = utxo <> utxoToDecommit (empty), so overhead = 5M - 3M.
  const expectedAccumulatorCommitment = computeG1CommitmentBytes(snap.accumulator, crs);
  const expectedDatumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 2n,
    snapshotNumber: 3n,
    contesters: [],
    contestationDeadline: GOLDEN_CLOSE_ANY_DEADLINE,
    accumulatorCommitment: expectedAccumulatorCommitment,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_CLOSE_UNUSED_DATUM_HEX);

  const expectedRedeemerCbor = closeRedeemerCbor("CloseUnused", {
    signatures,
    accumulatorHash: getAccumulatorHash(snap.accumulator, crs),
    appliedAccumulatorHash: getAccumulatorHash(snap.appliedAccumulator, crs),
    decommitOutputsHash: decommitOutputsHash(snap.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snap.utxoToCommit, snap.depositTxId),
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_CLOSE_UNUSED_REDEEMER_HEX);

  const result = buildCloseTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference,
    headId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    openVersion: 2n,
    confirmedSnapshot: { kind: "ConfirmedSnapshot", snapshot: snap, signatures: { signatures } },
    incrementalAction: "ToCommit",
    headInput,
    validityLowerSlot: LOWER_SLOT,
    validityUpperSlot: UPPER_SLOT,
    validityUpperPosixMs: slotPosix(UPPER_SLOT),
    participantSigner: PARTICIPANTS[0]!.bytes,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(result.redeemerKind).toBe("CloseUnused");
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_CLOSE_UNUSED_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_CLOSE_UNUSED_REDEEMER_HEX);
  expect(result.headAdaOverhead).toBe(GOLDEN_CLOSE_UNUSED_OVERHEAD);
  const decoded = decodeClosedDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(decoded!.version).toBe(2n);
  expect(decoded!.snapshotNumber).toBe(3n);
  expect(decoded!.headAdaOverhead).toBe(GOLDEN_CLOSE_UNUSED_OVERHEAD);
  expect(hex(decoded!.accumulatorCommitment)).toBe(hex(expectedAccumulatorCommitment));
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_CLOSE_UNUSED_MEM, steps: GOLDEN_CLOSE_UNUSED_STEPS },
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_CLOSE_UNUSED_FEE);
  expect(metadataText(result.tx)).toBe("HydraV2/CloseTx");
  expect(result.bodySize).toBe(GOLDEN_CLOSE_UNUSED_BODY);
  expect(result.txSize).toBe(GOLDEN_CLOSE_UNUSED_TX);
});

// ---------------------------------------------------------------------------
// 3. Close — CloseUsed (pending increment landed: snapshot.version = openVersion - 1)
// ---------------------------------------------------------------------------

test("close Used: applied accumulator datum, version-1 signature, exUnits equal golden", () => {
  const committed = mkCommitUtxos();
  const snap = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 1n,
    number: 3n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: committed,
    depositTxId: new Uint8Array(DEPOSIT_INPUT.id.toBuffer()),
    utxoToDecommit: null,
  });
  const signatures = signWithParties(snap, crs);
  // Applied: utxoInHead = utxo <> utxoToCommit (3M + 2,734,567) + overhead 2M.
  const headLovelace = sumLovelace(mkL2Utxos()) + sumLovelace(committed) + HEAD_ADA_OVERHEAD;
  const headInput = mkOpenHeadInput(
    2n,
    getAccumulatorHash(snap.appliedAccumulator, crs),
    HEAD_ADA_OVERHEAD,
    headLovelace,
  );

  const expectedAccumulatorCommitment = computeG1CommitmentBytes(snap.appliedAccumulator, crs);
  const expectedDatumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 2n,
    snapshotNumber: 3n,
    contesters: [],
    contestationDeadline: GOLDEN_CLOSE_ANY_DEADLINE,
    accumulatorCommitment: expectedAccumulatorCommitment,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_CLOSE_USED_DATUM_HEX);

  const expectedRedeemerCbor = closeRedeemerCbor("CloseUsed", {
    signatures,
    accumulatorHash: getAccumulatorHash(snap.accumulator, crs),
    appliedAccumulatorHash: getAccumulatorHash(snap.appliedAccumulator, crs),
    decommitOutputsHash: decommitOutputsHash(snap.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snap.utxoToCommit, snap.depositTxId),
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_CLOSE_USED_REDEEMER_HEX);

  const result = buildCloseTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference,
    headId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    openVersion: 2n,
    confirmedSnapshot: { kind: "ConfirmedSnapshot", snapshot: snap, signatures: { signatures } },
    incrementalAction: "NoThing",
    headInput,
    validityLowerSlot: LOWER_SLOT,
    validityUpperSlot: UPPER_SLOT,
    validityUpperPosixMs: slotPosix(UPPER_SLOT),
    participantSigner: PARTICIPANTS[0]!.bytes,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(result.redeemerKind).toBe("CloseUsed");
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_CLOSE_USED_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_CLOSE_USED_REDEEMER_HEX);
  expect(result.headAdaOverhead).toBe(GOLDEN_CLOSE_USED_OVERHEAD);
  const decoded = decodeClosedDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(decoded!.version).toBe(2n);
  expect(decoded!.snapshotNumber).toBe(3n);
  expect(decoded!.headAdaOverhead).toBe(GOLDEN_CLOSE_USED_OVERHEAD);
  expect(hex(decoded!.accumulatorCommitment)).toBe(hex(expectedAccumulatorCommitment));
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_CLOSE_USED_MEM, steps: GOLDEN_CLOSE_USED_STEPS },
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_CLOSE_USED_FEE);
  expect(result.bodySize).toBe(GOLDEN_CLOSE_USED_BODY);
  expect(result.txSize).toBe(GOLDEN_CLOSE_USED_TX);
});

// ---------------------------------------------------------------------------
// 4. Close — CloseInitial (initial snapshot: version 0, G1 generator commitment)
// ---------------------------------------------------------------------------

test("close Initial: empty redeemer, generator commitment, exUnits equal golden", () => {
  const headInput = mkOpenHeadInput(
    0n,
    getAccumulatorHash(buildFromUTxO([]), crs),
    INITIAL_OVERHEAD,
    INITIAL_OVERHEAD,
  );
  const generator = emptyAccumulatorCommitment();

  const expectedDatumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 0n,
    snapshotNumber: 0n,
    contesters: [],
    contestationDeadline: GOLDEN_CLOSE_ANY_DEADLINE,
    accumulatorCommitment: generator,
    headAdaOverhead: INITIAL_OVERHEAD,
  });
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_CLOSE_INIT_DATUM_HEX);

  const result = buildCloseTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference,
    headId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    openVersion: 0n,
    confirmedSnapshot: { kind: "InitialSnapshot", headId: new HeadId(HEAD_ID_BYTES) },
    incrementalAction: "NoThing",
    headInput,
    validityLowerSlot: LOWER_SLOT,
    validityUpperSlot: UPPER_SLOT,
    validityUpperPosixMs: slotPosix(UPPER_SLOT),
    participantSigner: PARTICIPANTS[0]!.bytes,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(result.redeemerKind).toBe("CloseInitial");
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_CLOSE_INIT_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_CLOSE_INIT_REDEEMER_HEX);
  expect(GOLDEN_CLOSE_INIT_REDEEMER_HEX).toBe("d87b9fd87980ff");
  const decoded = decodeClosedDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(decoded!.version).toBe(0n);
  expect(decoded!.snapshotNumber).toBe(0n);
  expect(decoded!.contesters).toEqual([]);
  expect(decoded!.headAdaOverhead).toBe(GOLDEN_CLOSE_INIT_OVERHEAD);
  expect(hex(decoded!.accumulatorCommitment)).toBe(hex(generator));
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_CLOSE_INIT_MEM, steps: GOLDEN_CLOSE_INIT_STEPS },
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_CLOSE_INIT_FEE);
  expect(result.bodySize).toBe(GOLDEN_CLOSE_INIT_BODY);
  expect(result.txSize).toBe(GOLDEN_CLOSE_INIT_TX);
});

// ---------------------------------------------------------------------------
// 5. Contest — ContestUnused (newer snapshot at open version, deadline pushed)
// ---------------------------------------------------------------------------

test("contest Unused: contester prefixed, deadline pushed, datum/redeemer/exUnits golden", () => {
  const closedDeadline = slotPosix(UPPER_SLOT) + 4_000n;
  const snapA = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 1n,
    number: 2n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: null,
  });
  const closedCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 2n,
    contesters: [],
    contestationDeadline: closedDeadline,
    accumulatorCommitment: computeG1CommitmentBytes(snapA.accumulator, crs),
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  const closedHead = mkClosedHeadInput(
    closedCbor,
    Value.add(
      Value.add(headTokensValue(HEAD_ID_HEX), Value.lovelaces(5_000_000n)),
      Value.singleAsset(POLICY_LT_HEX, ASSET_NAME_LT, 5n),
    ),
  );

  const snapC = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 1n,
    number: 3n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: null,
  });
  const signatures = signWithParties(snapC, crs);
  const contester = PARTICIPANTS[0]!.bytes;
  const newDeadline = closedDeadline + 4_000n;
  expect(newDeadline).toBe(GOLDEN_CONTEST_UNUSED_DEADLINE);

  const expectedAccumulatorCommitment = computeG1CommitmentBytes(snapC.accumulator, crs);
  const expectedDatumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 3n,
    contesters: [contester],
    contestationDeadline: newDeadline,
    accumulatorCommitment: expectedAccumulatorCommitment,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_CONTEST_UNUSED_DATUM_HEX);

  const expectedRedeemerCbor = contestRedeemerCbor("ContestUnused", {
    signatures,
    accumulatorHash: getAccumulatorHash(snapC.accumulator, crs),
    appliedAccumulatorHash: getAccumulatorHash(snapC.appliedAccumulator, crs),
    decommitOutputsHash: decommitOutputsHash(snapC.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snapC.utxoToCommit, snapC.depositTxId),
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_CONTEST_UNUSED_REDEEMER_HEX);

  const result = buildContestTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference,
    headId: HEAD_ID_BYTES,
    contestationPeriod: 4n,
    openVersion: 1n,
    snapshot: snapC,
    signatures,
    validityUpperSlot: CONTEST_SLOT,
    headInput: closedHead,
    participantSigner: contester,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(result.redeemerKind).toBe("ContestUnused");
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_CONTEST_UNUSED_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_CONTEST_UNUSED_REDEEMER_HEX);
  expect(result.contestationDeadline).toBe(GOLDEN_CONTEST_UNUSED_DEADLINE);
  expect(result.contester).toEqual(new Uint8Array(contester));

  const decoded = decodeClosedDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(decoded!.parties.map((p) => p.vkey)).toEqual(PARTIES.map((p) => p.vkey));
  expect(decoded!.version).toBe(1n);
  expect(decoded!.snapshotNumber).toBe(3n);
  expect(decoded!.contesters.map(hex)).toEqual([PARTICIPANTS[0]!.toHex()]);
  expect(decoded!.contestationDeadline).toBe(GOLDEN_CONTEST_UNUSED_DEADLINE);
  expect(decoded!.contestationPeriodMs).toBe(4_000n);
  expect(decoded!.depositPeriodMs).toBe(3_600_000n);
  expect(decoded!.headAdaOverhead).toBe(HEAD_ADA_OVERHEAD);
  expect(hex(decoded!.accumulatorCommitment)).toBe(hex(expectedAccumulatorCommitment));

  // Tx body invariants: upper validity only, contest metadata, value preserved.
  expect(result.tx.body.ttl).toBe(CONTEST_SLOT);
  expect(result.tx.body.validityIntervalStart).toBeUndefined();
  expect(
    (result.tx.body.refInputs ?? []).map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`),
  ).toEqual([HEAD_REF.toString()]);
  expect(result.tx.body.requiredSigners?.map((h) => h.toString().toLowerCase())).toEqual([
    PARTICIPANTS[0]!.toHex(),
  ]);
  expect(result.tx.body.outputs.length).toBe(2);
  expect(result.tx.body.outputs[0]!.address.toString()).toBe(
    closedHead.resolved.address.toString(),
  );
  expect(result.tx.body.outputs[0]!.value.toJson()).toEqual(
    closedHead.resolved.value.toJson(),
  );
  expect(metadataText(result.tx)).toBe(HYDRA_CONTEST_TX_NAME);
  expect(HYDRA_CONTEST_TX_NAME).toBe("HydraV2/ContestTx");
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_CONTEST_UNUSED_MEM, steps: GOLDEN_CONTEST_UNUSED_STEPS },
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_CONTEST_UNUSED_FEE);
  expect(result.bodySize).toBe(GOLDEN_CONTEST_UNUSED_BODY);
  expect(result.txSize).toBe(GOLDEN_CONTEST_UNUSED_TX);
  const decodedTx = Tx.fromCbor(result.txBytes);
  expect(decodedTx.body.outputs.length).toBe(2);
});

// ---------------------------------------------------------------------------
// 6. Contest — ContestUsed (snapshot.version = openVersion - 1; last contester)
// ---------------------------------------------------------------------------

test("contest Used: applied accumulator, deadline stalled by last contester, exUnits golden", () => {
  const closedDeadline = slotPosix(UPPER_SLOT) + 4_000n;
  const twoParties = [PARTIES[0]!, PARTIES[1]!] as const;
  const twoParticipants = [PARTICIPANTS[0]!, PARTICIPANTS[1]!] as const;
  const closedCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: twoParties,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 2n,
    snapshotNumber: 4n,
    contesters: [PARTICIPANTS[0]!.bytes],
    contestationDeadline: closedDeadline,
    accumulatorCommitment: emptyAccumulatorCommitment(),
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(closedDeadline).toBe(GOLDEN_CONTEST_USED_CLOSED);
  const tokens2 = headTokenEntry(HEAD_ID_HEX, twoParticipants);
  const closedHead = mkClosedHeadInput(
    closedCbor,
    Value.add(new Value([tokens2]), Value.lovelaces(9_000_000n)),
  );

  // Snapshot signed at openVersion - 1 with a pending increment that already landed.
  const snapUsed = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 1n,
    number: 5n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: mkCommitUtxos(),
    depositTxId: new Uint8Array(DEPOSIT_INPUT.id.toBuffer()),
    utxoToDecommit: null,
  });
  const signatures = signWithParties(snapUsed, crs, PARTY_KEYS.slice(0, 2));
  const contester = PARTICIPANTS[1]!.bytes;

  const expectedAccumulatorCommitment = computeG1CommitmentBytes(snapUsed.appliedAccumulator, crs);
  const expectedDatumCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: twoParties,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 2n,
    snapshotNumber: 5n,
    contesters: [contester, PARTICIPANTS[0]!.bytes],
    contestationDeadline: closedDeadline,
    accumulatorCommitment: expectedAccumulatorCommitment,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_CONTEST_USED_DATUM_HEX);

  const expectedRedeemerCbor = contestRedeemerCbor("ContestUsed", {
    signatures,
    accumulatorHash: getAccumulatorHash(snapUsed.accumulator, crs),
    appliedAccumulatorHash: getAccumulatorHash(snapUsed.appliedAccumulator, crs),
    decommitOutputsHash: decommitOutputsHash(snapUsed.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snapUsed.utxoToCommit, snapUsed.depositTxId),
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_CONTEST_USED_REDEEMER_HEX);

  const result = buildContestTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    genesisInfos: GENESIS,
    headReference,
    headId: HEAD_ID_BYTES,
    contestationPeriod: 4n,
    openVersion: 2n,
    snapshot: snapUsed,
    signatures,
    validityUpperSlot: CONTEST_SLOT,
    headInput: closedHead,
    participantSigner: contester,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  expect(result.redeemerKind).toBe("ContestUsed");
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_CONTEST_USED_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_CONTEST_USED_REDEEMER_HEX);
  // Two parties: adding the second contester fills the list -> deadline not pushed.
  expect(result.contestationDeadline).toBe(GOLDEN_CONTEST_USED_DEADLINE);
  expect(result.contestationDeadline).toBe(closedDeadline);

  const decoded = decodeClosedDatum(result.headDatum);
  expect(decoded).not.toBeNull();
  expect(decoded!.parties.map((p) => p.vkey)).toEqual([twoParties[0]!.vkey, twoParties[1]!.vkey]);
  expect(decoded!.version).toBe(2n);
  expect(decoded!.snapshotNumber).toBe(5n);
  expect(decoded!.contesters.map(hex)).toEqual([
    PARTICIPANTS[1]!.toHex(),
    PARTICIPANTS[0]!.toHex(),
  ]);
  expect(decoded!.contestationDeadline).toBe(GOLDEN_CONTEST_USED_DEADLINE);
  expect(decoded!.headAdaOverhead).toBe(HEAD_ADA_OVERHEAD);
  expect(hex(decoded!.accumulatorCommitment)).toBe(hex(expectedAccumulatorCommitment));
  expect(result.tx.body.requiredSigners?.map((h) => h.toString().toLowerCase())).toEqual([
    PARTICIPANTS[1]!.toHex(),
  ]);
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_CONTEST_USED_MEM, steps: GOLDEN_CONTEST_USED_STEPS },
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_CONTEST_USED_FEE);
  expect(result.bodySize).toBe(GOLDEN_CONTEST_USED_BODY);
  expect(result.txSize).toBe(GOLDEN_CONTEST_USED_TX);
});

// ---------------------------------------------------------------------------
// 7. Contest — snapshot number not newer than the closed datum (named error)
// ---------------------------------------------------------------------------

test("contest older snapshot number fails with named ContestTooOldSnapshotError (TooOldSnapshot)", () => {
  const closedDeadline = slotPosix(UPPER_SLOT) + 4_000n;
  const closedSnap = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: 1n,
    number: 2n,
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: null,
  });
  const closedCbor = closedDatumCbor({
    headId: HEAD_ID_BYTES,
    parties: PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 2n,
    contesters: [],
    contestationDeadline: closedDeadline,
    accumulatorCommitment: computeG1CommitmentBytes(closedSnap.accumulator, crs),
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  const closedHead = mkClosedHeadInput(
    closedCbor,
    Value.add(
      Value.add(headTokensValue(HEAD_ID_HEX), Value.lovelaces(5_000_000n)),
      Value.singleAsset(POLICY_LT_HEX, ASSET_NAME_LT, 5n),
    ),
  );

  function contestWithNumber(number: bigint): unknown {
    const snapOld = snapshot({
      headId: new HeadId(HEAD_ID_BYTES),
      version: 1n,
      number,
      confirmed: [],
      utxo: mkL2Utxos(),
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: null,
    });
    const signatures = signWithParties(snapOld, crs);
    try {
      buildContestTx({
        network: "testnet",
        protocolParams: L1_PROTOCOL_PARAMETERS,
        genesisInfos: GENESIS,
        headReference,
        headId: HEAD_ID_BYTES,
        contestationPeriod: 4n,
        openVersion: 1n,
        snapshot: snapOld,
        signatures,
        validityUpperSlot: CONTEST_SLOT,
        headInput: closedHead,
        participantSigner: PARTICIPANTS[0]!.bytes,
        utxos: [mkWalletInput()],
        changeAddress: CHANGE_ADDR,
      });
      return null;
    } catch (error) {
      return error;
    }
  }

  // Equal number is not newer (mustBeNewer is strict); an older number also fails.
  for (const number of [2n, 1n]) {
    const error = contestWithNumber(number);
    expect(error).toBeInstanceOf(ContestTooOldSnapshotError);
    const named = error as ContestTooOldSnapshotError & { name: string; code: string };
    expect(named.name).toBe("ContestTooOldSnapshotError");
    expect(named.code).toBe("TooOldSnapshot");
    expect(named.code).toBe(CONTEST_TOO_OLD_SNAPSHOT);
    expect(named.message).toContain("TooOldSnapshot");
    expect(named.message).toContain(`closed snapshot number 2`);
  }
});
