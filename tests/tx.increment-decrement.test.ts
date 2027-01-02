/**
 * Slice 17 — Increment + Decrement L1 tx builders.
 *
 * Acceptance coverage:
 *  1. datums / redeemers equal frozen golden CBOR; both txs build with buildooor
 *     on a synthetic fixture UTxO set and their script exUnits equal golden;
 *  2. deposit deadline and deposit-period fields equal golden for the fixture;
 *  3. decrement outputs pay the decommit UTxOs at their L1 address/value (golden).
 *
 * Golden provenance (pinned cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525, hydra-node 2.5.0):
 *  - `Hydra.Contract.HeadState`: `Input` `makeIsDataIndexed` Increment=0,
 *    Decrement=1; `IncrementRedeemer` / `DecrementRedeemer` `unstableMakeIsData`
 *    (single constructor index 0) field order from the Haskell records;
 *    `Increment` wraps `IncrementRedeemer`, `Decrement` wraps `DecrementRedeemer`;
 *    `OpenDatum` field order `[headSeed, headId, parties, contestationPeriod,
 *    depositPeriod, version, accumulatorHash, headAdaOverhead]` under
 *    `State.Open = Constr 0`.
 *  - `Hydra.Tx.Increment.incrementTx` / `Hydra.Tx.Decrement.decrementTx`: inputs,
 *    reference-script witness for νHead, deposit Claim witness, required signer,
 *    upper validity bound (increment only), metadata 55555 "HydraV2/IncrementTx" /
 *    "HydraV2/DecrementTx", head output datum version+1 / accumulator / value
 *    updates, decommit outputs from `UTxO.txOutputs utxoToDecommit` (TxIn order).
 *  - `Hydra.Contract.Head.checkIncrement` / `checkDecrement`: on-chain message
 *    recomputes commitOutputsHash from deposit commits + deposit tx id and
 *    decommitOutputsHash from the materialised decommit outputs. Increment signs
 *    the slice 06 Snapshot (empty decommit hash). Decrement signs the on-chain
 *    recomputed decommit hash: ledger `serialiseData` writes definite-length maps
 *    while slice 06 `hashUTxO` (via `dataToCbor`) writes indefinite-length maps,
 *    so for multi-asset Value maps the two hashes differ. `onChainDecommitOutputsHash`
 *    (src/tx/decrement.ts) implements the ledger encoding; the fixture signs the
 *    corrected signable fields so both scripts evaluate successfully.
 *  - Script hashes / addresses from slice 14 vendored contracts; deposit datum and
 *    Claim redeemer from slice 16 (`commitDatum`).
 *
 * Like slices 15/16 there is no Haskell hydra-tx binary in the pinned image, so
 * the CBOR goldens below pin the Haskell layout / determinism produced by the same
 * canonical Plutus Data encoder (frozen here, not an independent byte oracle).
 * Measured tx sizes, fees, change and script exUnits are frozen for this fixture
 * and emitted as `event=increment_tx_build ...` / `event=decrement_tx_build ...`.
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
import { DataConstr, DataI, dataToCbor, dataFromCbor } from "@harmoniclabs/plutus-data";
import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  type HydraSigningKey,
} from "../src/crypto/hydraKeys";
import {
  commitOutputsHash,
  decommitOutputsHash,
  signSnapshot,
  signSnapshotFields,
  snapshotSignableFields,
} from "../src/crypto/snapshotSignature";
import { loadCRS, type CRS } from "../src/accumulator/crs";
import { getAccumulatorHash } from "../src/accumulator/accumulator";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import {
  OnChainId,
  contestationPeriodToChainMs,
  depositPeriodToChainMs,
} from "../src/tx/params";
import {
  headTokenEntry,
  hydraHeadAddress,
  HYDRA_HEAD_V2_ASSET_NAME,
} from "../src/tx/init";
import {
  decodeDepositDatumCbor,
  depositDatum,
  depositDatumCbor,
  parseCommittedUTxO,
} from "../src/tx/commitDatum";
import { hydraDepositAddress } from "../src/tx/commitDraft";
import {
  hydraScriptArtifacts,
  hydraScriptCatalogue,
} from "../src/tx/scriptCatalogue";
import { newScriptRegistry } from "../src/tx/scriptRegistry";
import {
  HYDRA_INCREMENT_TX_NAME,
  buildIncrementTx,
  incrementHeadDatum,
  incrementRedeemerCbor,
} from "../src/tx/increment";
import {
  HYDRA_DECREMENT_TX_NAME,
  buildDecrementTx,
  decrementHeadDatum,
  decrementRedeemerCbor,
  onChainDecommitOutputsHash,
} from "../src/tx/decrement";
import { HeadId, snapshotNumber, snapshotVersion } from "../src/wire/headTypes";
import { snapshot, type Snapshot } from "../src/wire/snapshot";
import type { Data } from "@harmoniclabs/plutus-data";

// ---------------------------------------------------------------------------
// Protocol params fixture (same L1 shape as slice 10/15/16).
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

const USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
const OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const DECOMMIT_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));
const CHANGE_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x55)));

const HEAD_ID_HEX = "a347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f";
const HEAD_ID_BYTES = hexToBytes(HEAD_ID_HEX);
const CRS_ID_HEX = "74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d";
const POLICY_TOK_HEX = "44".repeat(28);
const ASSET_NAME_TOK = new Uint8Array(Buffer.from("TOK", "utf8"));
const POLICY_LT_HEX = "55".repeat(28);
const ASSET_NAME_LT = new Uint8Array(Buffer.from("LT", "utf8"));

const SEED_TX_ID_HEX = "ab".repeat(32);
const SEED = new TxOutRef({ id: new Hash32(SEED_TX_ID_HEX), index: 0 });

const HEAD_INPUT = new TxOutRef({ id: new Hash32("11".repeat(32)), index: 0 });
const DEPOSIT_INPUT = new TxOutRef({ id: new Hash32("22".repeat(32)), index: 0 });
const WALLET_INPUT = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });
const HEAD_REF = new TxOutRef({ id: new Hash32("0a".repeat(32)), index: 0 });
const CRS_REF = new TxOutRef({ id: new Hash32("0b".repeat(32)), index: 0 });

const COMMIT_A_REF = new TxOutRef({ id: new Hash32("c1".repeat(32)), index: 0 });
const COMMIT_B_REF = new TxOutRef({ id: new Hash32("c2".repeat(32)), index: 1 });

const DECOMMIT_A_REF = new TxOutRef({ id: new Hash32("d1".repeat(32)), index: 0 });
const DECOMMIT_B_REF = new TxOutRef({ id: new Hash32("d2".repeat(32)), index: 0 });

// Party seeds chosen so participant OnChainIds (token names under the head policy)
// all sort after "HydraHeadV2" (0x48 first byte) under both byte-string comparators:
// standard lexicographic and plutus-machine's length-first lessThanByteString. The
// deposit validator's Aiken dict lookup then finds the state token at the head of
// the asset map.
const PARTY_KEYS: readonly { signingKey: HydraSigningKey; seed: string }[] = [
  { signingKey: generateSigningKey("alice"), seed: "alice" },
  { signingKey: generateSigningKey("bob"), seed: "bob" },
  { signingKey: generateSigningKey("zcarol-17"), seed: "zcarol-17" },
];
const PARTIES = PARTY_KEYS.map((entry) => deriveParty(entry.signingKey));
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));

const HEAD_PARAMETERS = {
  contestationPeriod: 4n,
  depositPeriod: 3600n * 1_000_000_000_000n, // 3600 s in picoseconds
  parties: PARTIES,
} as const;

const SNAPSHOT_VERSION = 1n;
const SNAPSHOT_NUMBER = 2n;
const UPPER_SLOT = 12_345n;
const DEPOSIT_DEADLINE = 1_800_000_000_000n; // POSIXTime milliseconds
const HEAD_ADA_OVERHEAD = 2_000_000n;

// Frozen goldens (filled from the pinned Haskell layout; see header provenance).
const GOLDEN_CONTESTATION_MS = 4_000n;
const GOLDEN_DEPOSIT_PERIOD_MS = 3_600_000n;
const GOLDEN_DEPOSIT_DEADLINE = DEPOSIT_DEADLINE;

const GOLDEN_DECOMMIT_A_ADDRESS = "addr_test1vqenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvc9myyf9" as `addr_test1${string}`;
const GOLDEN_DECOMMIT_B_ADDRESS = "addr_test1vq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygswahgq5" as `addr_test1${string}`;
const GOLDEN_INCREMENT_DATUM_HEX =
  "d8799fd8799fd8799f5820abababababababababababababababababababababababababababababababab00ff581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff025820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a3615221a001e8480ffff";
const GOLDEN_INCREMENT_REDEEMER_HEX =
  "d8799fd8799f9f5840bee0e0495c193fbfd0ad20ada11ca3d3c3af068a373e1a006b3cc5bdf67f6e97c9e73fa28751af8ce16467ef5fb56f8c9463175b31313892627cb6ae49aadc0e5840f82dbb1fa8b0d6d86285e14f4350d64f66fb815abf10f2044cef1746992a459dbfec384041bc5b2f1ad41c2bc7550675919592ff9d333297acb5fb779a95f7045840180383993fc6071613089ab13a487c17d70bf45fc47805d91d12b095ff1385327e11dca4e92ee0e091fd795bf7e58d8b128347e81bacba64a2d65fc6f6e04607ff02d8799f5820222222222222222222222222222222222222222222222222222222222222222200ff58205eef20e8f5181907e2d90f1d80b04f722e348f885db6e53ab46dd6bc0f84c9c35820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855ffff";
const GOLDEN_DECREMENT_DATUM_HEX =
  "d8799fd8799fd8799f5820abababababababababababababababababababababababababababababababab00ff581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ffd8799f190fa0ffd8799f1a0036ee80ff02582016b31bda0d00c1a5a47af3be311c4c5d7dd0e12c9981c4004838d880d0e06e881a001e8480ffff";
const GOLDEN_DECREMENT_REDEEMER_HEX =
  "d87a9fd8799f9f5840217a014a18a83964b0db8c40776109a3d6c15abdcb628f330888dad83bf1680e2546498a371799421155a2c35ae58b3b37dd9c8a72cf71dc71529a126eb76e0a58407e3ce4306ff2239827e78c4964370fe4cfc1bf3da71a491a1ecd190807e3d7d676dd162b761898cf12580055f4fd0413bfe444faf069739bec5a731350ebf00e5840ee720ceb9edaa730a5d9c82dbc46e1c33fe5e385dd67f0e702bbf6a1f4e92ae787a83e86ac0fd623ddb2a19f1345325300d1fe9e15fd9c356987261b8b82340fff02025820c347af7e39f9f3c732a7678653fcb4c5ede588a014c2d7216004d5297a36152258205df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456ffff";
const GOLDEN_INCREMENT_BODY_BYTES = 831;
const GOLDEN_INCREMENT_TX_BYTES = 3078;
const GOLDEN_INCREMENT_FEE = 2n;
const GOLDEN_INCREMENT_CHANGE = 4_999_998n;
const GOLDEN_INCREMENT_EX_UNITS_HEAD_MEM = 2_228_480n;
const GOLDEN_INCREMENT_EX_UNITS_HEAD_STEPS = 610_860_366n;
const GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_MEM = 129_455n;
const GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_STEPS = 43_211_688n;
const GOLDEN_DECREMENT_BODY_BYTES = 883;
const GOLDEN_DECREMENT_TX_BYTES = 1209;
const GOLDEN_DECREMENT_FEE = 2n;
const GOLDEN_DECREMENT_CHANGE = 4_999_998n;
const GOLDEN_DECREMENT_EX_UNITS_MEM = 2_167_480n;
const GOLDEN_DECREMENT_EX_UNITS_STEPS = 632_044_595n;

function hex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

function tokenValue(): Value {
  return Value.add(
    Value.lovelaces(1_234_567n),
    Value.singleAsset(POLICY_TOK_HEX, ASSET_NAME_TOK, 2n),
  );
}

function headTokensValue(headPolicyHex: string): Value {
  const entry = headTokenEntry(headPolicyHex, PARTICIPANTS);
  return new Value([entry]);
}

function mkDepositOutput(
  headIdHex: string,
  deadline: bigint,
  committed: readonly UTxO[],
): TxOut {
  const depositValue = committed.reduce(
    (acc, utxo) => Value.add(acc, utxo.resolved.value),
    Value.zero,
  );
  const commits = parseCommittedUTxO(committed);
  return new TxOut({
    address: hydraDepositAddress("testnet"),
    value: depositValue,
    datum: depositDatum({ headId: headIdHex, deadline, commits }),
  });
}

function mkHeadInput(headDatum: DataConstr, value: Value): UTxO {
  return new UTxO({
    utxoRef: HEAD_INPUT,
    resolved: new TxOut({
      address: hydraHeadAddress("testnet"),
      value,
      datum: headDatum,
    }),
  });
}

function mkWalletInput(): UTxO {
  return new UTxO({
    utxoRef: WALLET_INPUT,
    resolved: new TxOut({ address: CHANGE_ADDR, value: Value.lovelaces(5_000_000n) }),
  });
}

function mkHeadReference(artifacts: ReturnType<typeof hydraScriptArtifacts>): UTxO {
  return new UTxO({
    utxoRef: HEAD_REF,
    resolved: new TxOut({
      address: Address.testnet(Credential.script(artifacts.head.script.hash)),
      value: Value.lovelaces(45_862_710n),
      refScript: artifacts.head.script,
    }),
  });
}

const HEAD_ADDRESS = Address.testnet(Credential.script(new Uint8Array(Buffer.from(hydraScriptCatalogue().headScriptHash, "hex"))));

function mkCommittedUTxOs(): UTxO[] {
  const a = new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(1_500_000n) });
  // second commit carries a token and an inline datum so preSerializedOutput hashing is exercised.
  const b = new TxOut({
    address: USER_ADDR,
    value: tokenValue(),
    datum: new DataConstr(0n, [new DataI(7n)]),
  });
  return [
    new UTxO({ utxoRef: COMMIT_A_REF, resolved: a }),
    new UTxO({ utxoRef: COMMIT_B_REF, resolved: b }),
  ];
}

function mkL2Utxos(): UTxO[] {
  return [
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e1".repeat(32)), index: 0 }),
      resolved: new TxOut({ address: USER_ADDR, value: Value.lovelaces(2_000_000n) }),
    }),
    new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32("e2".repeat(32)), index: 0 }),
      resolved: new TxOut({
        address: OTHER_ADDR,
        value: Value.lovelaces(1_000_000n),
      }),
    }),
  ];
}

function mkDecommitUtxos(): UTxO[] {
  const a = new TxOut({
    address: DECOMMIT_ADDR,
    value: Value.add(Value.lovelaces(1_250_000n), Value.singleAsset(POLICY_TOK_HEX, ASSET_NAME_TOK, 2n)),
  });
  const b = new TxOut({
    address: OTHER_ADDR,
    value: Value.lovelaces(2_100_000n),
    datum: new DataConstr(0n, [new DataI(9n)]),
  });
  return [
    new UTxO({ utxoRef: DECOMMIT_A_REF, resolved: a }),
    new UTxO({ utxoRef: DECOMMIT_B_REF, resolved: b }),
  ];
}

/** Sign a snapshot with every party key in parties order. */
function signSnapshotParties(snap: Snapshot, crs: CRS): Uint8Array[] {
  return PARTY_KEYS.map(({ signingKey }) => signSnapshot(signingKey, snap, crs));
}

/**
 * Sign a decrement snapshot with the on-chain `decommitOutputsHash` recomputed
 * from the materialised outputs (`serialiseData` definite maps). Slice 06's
 * `hashUTxO` uses `dataToCbor` indefinite maps, so its non-empty decommit hash
 * differs from what `checkDecrement` recomputes; the validator + signatures must
 * agree on the ledger encoding.
 */
function signDecrementSnapshotParties(snap: Snapshot, crs: CRS): Uint8Array[] {
  const fields = snapshotSignableFields(snap, crs);
  const corrected = {
    ...fields,
    decommitOutputsHash: onChainDecommitOutputsHash(snap.utxoToDecommit),
  };
  return PARTY_KEYS.map(({ signingKey }) => signSnapshotFields(signingKey, corrected));
}

function incrementFixture(): {
  crs: CRS;
  committed: UTxO[];
  depositInput: UTxO;
  snapshot: Snapshot;
  signatures: Uint8Array[];
  headInput: UTxO;
} {
  const crs = loadCRS();
  const committed = mkCommittedUTxOs();
  const depositInput = new UTxO({
    utxoRef: DEPOSIT_INPUT,
    resolved: mkDepositOutput(HEAD_ID_HEX, DEPOSIT_DEADLINE, committed),
  });
  const snap = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: snapshotVersion(SNAPSHOT_VERSION),
    number: snapshotNumber(SNAPSHOT_NUMBER),
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: committed,
    depositTxId: new Uint8Array(Buffer.from(DEPOSIT_INPUT.id.toBuffer())),
    utxoToDecommit: null,
  });
  const signatures = signSnapshotParties(snap, crs);

  const prevAccHash = getAccumulatorHash(snap.accumulator, crs);
  const headDatum = incrementHeadDatum({
    seedTxIn: SEED,
    policyId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    version: SNAPSHOT_VERSION,
    accumulatorHash: prevAccHash,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  const headValue = Value.add(
    Value.add(headTokensValue(HEAD_ID_HEX), Value.lovelaces(4_000_000n)),
    Value.singleAsset(POLICY_LT_HEX, ASSET_NAME_LT, 5n),
  );
  const headInput = mkHeadInput(headDatum, headValue);

  return { crs, committed, depositInput, snapshot: snap, signatures, headInput };
}

function decrementFixture(): {
  crs: CRS;
  decommit: UTxO[];
  snapshot: Snapshot;
  signatures: Uint8Array[];
  headInput: UTxO;
} {
  const crs = loadCRS();
  const decommit = mkDecommitUtxos();
  // Intentionally pass the decommit UTxOs unsorted: the builder must pay them in
  // TxIn order (UTxO Map order = UTxO.txOutputs).
  const snap = snapshot({
    headId: new HeadId(HEAD_ID_BYTES),
    version: snapshotVersion(SNAPSHOT_VERSION),
    number: snapshotNumber(SNAPSHOT_NUMBER),
    confirmed: [],
    utxo: mkL2Utxos(),
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: [decommit[1]!, decommit[0]!],
  });
  const signatures = signDecrementSnapshotParties(snap, crs);

  const prevAccHash = getAccumulatorHash(snap.accumulator, crs);
  const headDatum = decrementHeadDatum({
    seedTxIn: SEED,
    policyId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    version: SNAPSHOT_VERSION,
    accumulatorHash: prevAccHash,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  const headValue = Value.add(
    Value.add(headTokensValue(HEAD_ID_HEX), Value.lovelaces(6_500_000n)),
    Value.singleAsset(POLICY_TOK_HEX, ASSET_NAME_TOK, 5n),
  );
  const headInput = mkHeadInput(headDatum, headValue);

  return { crs, decommit, snapshot: snap, signatures, headInput };
}

// ---------------------------------------------------------------------------
// 1. Increment
// ---------------------------------------------------------------------------

test("increment: datum/redeemer golden, head update, deposit fields, exUnits", () => {
  const fx = incrementFixture();
  const artifacts = hydraScriptArtifacts();

  // ScriptRegistry integration: the νHead reference output we pass carries the
  // pinned vHead script and resolves via slice 14.
  const headReference = mkHeadReference(artifacts);
  const crsReferenceOut = new TxOut({
    address: Address.testnet(Credential.script(artifacts.crs.script.hash)),
    value: Value.lovelaces(45_862_710n),
    refScript: artifacts.crs.script,
  });
  const registry = newScriptRegistry([
    { utxoRef: headReference.utxoRef, resolved: headReference.resolved },
    { utxoRef: CRS_REF, resolved: crsReferenceOut },
  ]);
  expect(registry.ok).toBe(true);
  if (!registry.ok) throw new Error("registry");
  expect(registry.registry.headReference.utxoRef.toString()).toBe(HEAD_REF.toString());
  expect(
    (registry.registry.headReference.resolved.refScript as { hash: { toString(): string } }).hash
      .toString()
      .toLowerCase(),
  ).toBe(hydraScriptCatalogue().headScriptHash);

  // Expected post-increment head datum built independently from the fixture.
  const expectedAccumulatorHash = getAccumulatorHash(fx.snapshot.accumulator, fx.crs);
  const appliedAccumulatorHash = getAccumulatorHash(fx.snapshot.appliedAccumulator, fx.crs);
  const expectedDecommitHash = decommitOutputsHash(fx.snapshot.utxoToDecommit);
  const expectedCommitHash = commitOutputsHash(fx.snapshot.utxoToCommit, fx.snapshot.depositTxId);
  const expectedHeadDatum = incrementHeadDatum({
    seedTxIn: SEED,
    policyId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    version: SNAPSHOT_NUMBER, // prevVersion + 1
    accumulatorHash: expectedAccumulatorHash,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  const expectedDatumCbor = new Uint8Array(dataToCbor(expectedHeadDatum));
  expect(hex(expectedDatumCbor)).toBe(GOLDEN_INCREMENT_DATUM_HEX);

  // Deposit datum fields (golden deadline / period).
  const depositDatumOnInput = fx.depositInput.resolved.datum;
  expect(depositDatumOnInput).toBeInstanceOf(DataConstr);
  const decodedDeposit = decodeDepositDatumCbor(
    new Uint8Array(dataToCbor(depositDatumOnInput as DataConstr)),
  );
  expect(decodedDeposit).not.toBeNull();
  expect(decodedDeposit!.deadline).toBe(GOLDEN_DEPOSIT_DEADLINE);
  expect(decodedDeposit!.headIdHex).toBe(HEAD_ID_HEX);
  expect(decodedDeposit!.commits.map((c) => `${c.txIdHex}#${c.index}`)).toEqual([
    `${"c1".repeat(32)}#0`,
    `${"c2".repeat(32)}#1`,
  ]);
  expect(contestationPeriodToChainMs(HEAD_PARAMETERS.contestationPeriod)).toBe(
    GOLDEN_CONTESTATION_MS,
  );
  expect(depositPeriodToChainMs(HEAD_PARAMETERS.depositPeriod)).toBe(GOLDEN_DEPOSIT_PERIOD_MS);

  // Redeemer golden CBOR from the same fields the tx builder passes.
  const expectedRedeemerCbor = incrementRedeemerCbor({
    signatures: fx.signatures,
    snapshotNumber: fx.snapshot.number,
    increment: fx.depositInput.utxoRef,
    appliedAccumulatorHash,
    decommitOutputsHash: expectedDecommitHash,
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_INCREMENT_REDEEMER_HEX);

  const result = buildIncrementTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headReference,
    seedTxIn: SEED,
    headId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    headInput: fx.headInput,
    depositInput: fx.depositInput,
    snapshot: fx.snapshot,
    signatures: fx.signatures,
    participantSigner: PARTICIPANTS[0]!.bytes,
    upperValiditySlot: UPPER_SLOT,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: datum/redeemer CBOR equal golden.
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_INCREMENT_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_INCREMENT_REDEEMER_HEX);
  expect(result.headDatumCbor.length).toBeGreaterThan(0);

  // Acceptance 2: deposit deadline + period fields equal golden.
  expect(result.depositDeadline).toBe(GOLDEN_DEPOSIT_DEADLINE);
  expect(result.depositPeriodMs).toBe(GOLDEN_DEPOSIT_PERIOD_MS);
  expect(result.headAdaOverhead).toBe(HEAD_ADA_OVERHEAD);
  // Decode the produced head datum: fields [headSeed, headId, parties, cperiod,
  // dperiod, version, accumulatorHash, headAdaOverhead].
  const decodedHead = dataFromCbor(result.headDatumCbor) as DataConstr;
  expect(decodedHead.constr).toBe(0n);
  const open = decodedHead.fields[0] as DataConstr;
  expect(open.constr).toBe(0n);
  expect(open.fields.length).toBe(8);
  expect((open.fields[4] as DataConstr).fields[0]).toBeInstanceOf(DataI);
  expect(((open.fields[4] as DataConstr).fields[0] as DataI).int).toBe(GOLDEN_DEPOSIT_PERIOD_MS);
  expect((open.fields[5] as DataI).int).toBe(SNAPSHOT_NUMBER);
  expect(((open.fields[7] as DataI).int)).toBe(HEAD_ADA_OVERHEAD);
  expect(hex((open.fields[6] as { bytes: Uint8Array }).bytes)).toBe(hex(expectedAccumulatorHash));
  expect(((open.fields[2] as { list: { bytes: Uint8Array }[] }).list).map((d) => hex(d.bytes))).toEqual(
    PARTIES.map((p) => p.vkey),
  );

  // Tx body invariants.
  const inputRefs = result.tx.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`);
  expect(inputRefs).toContain(HEAD_INPUT.toString());
  expect(inputRefs).toContain(DEPOSIT_INPUT.toString());
  expect(inputRefs).toContain(WALLET_INPUT.toString());
  expect(result.headInputIndex).toBe(0);
  expect(result.depositInputIndex).toBe(1);
  const refInputs = (result.tx.body.refInputs ?? []).map(
    (i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`,
  );
  expect(refInputs).toEqual([HEAD_REF.toString()]);
  expect(result.tx.body.ttl).toBe(UPPER_SLOT);
  expect(result.tx.body.requiredSigners?.map((h) => h.toString().toLowerCase())).toEqual([
    PARTICIPANTS[0]!.toHex(),
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_INCREMENT_FEE);
  expect(result.headOutput.address.toString()).toBe(HEAD_ADDRESS.toString());
  expect(result.headOutput.value.toJson()).toEqual(
    Value.add(fx.headInput.resolved.value, result.depositedValue).toJson(),
  );
  expect(result.tx.body.outputs.length).toBe(2);
  expect(result.tx.body.outputs[1]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[1]!.value.lovelaces).toBe(GOLDEN_INCREMENT_CHANGE);

  // Aux metadata 55555 = HydraV2/IncrementTx.
  const meta = (result.tx.auxiliaryData as unknown as {
    metadata?: { metadata?: Record<string, { text?: string }> };
  })?.metadata?.metadata;
  expect(meta?.["55555"]?.text).toBe(HYDRA_INCREMENT_TX_NAME);
  expect(HYDRA_INCREMENT_TX_NAME).toBe("HydraV2/IncrementTx");

  // Redeemers and script exUnits equal golden (index 0 = head, index 1 = deposit).
  const spendRedeemers = result.exUnits.filter((e) => e.tag === 0);
  expect(spendRedeemers.length).toBe(2);
  expect(result.exUnits).toEqual([
    { tag: 0, index: 0, mem: GOLDEN_INCREMENT_EX_UNITS_HEAD_MEM, steps: GOLDEN_INCREMENT_EX_UNITS_HEAD_STEPS },
    { tag: 0, index: 1, mem: GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_MEM, steps: GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_STEPS },
  ]);
  expect(result.totalExUnitsMem).toBe(
    GOLDEN_INCREMENT_EX_UNITS_HEAD_MEM + GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_MEM,
  );
  expect(result.totalExUnitsSteps).toBe(
    GOLDEN_INCREMENT_EX_UNITS_HEAD_STEPS + GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_STEPS,
  );

  // Inline deposit script witness (νHead is referenced via refInput, not inlined).
  const inlineV3 = (result.tx.witnesses.plutusV3Scripts ?? []).map((s) =>
    s.hash.toString().toLowerCase(),
  );
  expect(inlineV3).toEqual([hydraScriptCatalogue().depositScriptHash]);
  const redeemers = result.tx.witnesses.redeemers ?? [];
  expect(redeemers.length).toBe(2);
  expect(hex(new Uint8Array(dataToCbor(redeemers[0]!.data as DataConstr)))).toBe(
    GOLDEN_INCREMENT_REDEEMER_HEX,
  );
  expect(redeemers[0]!.tag).toBe(0);
  expect(redeemers[0]!.index).toBe(0);
  expect(redeemers[1]!.index).toBe(1);

  // Acceptance 1: measured tx/body sizes match golden, round-trip decodes.
  expect(result.bodySize).toBe(GOLDEN_INCREMENT_BODY_BYTES);
  expect(result.txSize).toBe(GOLDEN_INCREMENT_TX_BYTES);
  const decoded = Tx.fromCbor(result.txBytes);
  expect(decoded.body.hash.toString().toLowerCase()).toBe(
    result.tx.body.hash.toString().toLowerCase(),
  );
  expect(decoded.body.outputs.length).toBe(2);

  console.log(
    `event=increment_golden datum_bytes=${result.headDatumCbor.length} redeemer_bytes=${result.redeemerCbor.length} ` +
      `body_bytes=${result.bodySize} tx_bytes=${result.txSize} fee=${result.fee.toString()} ` +
      `change=${result.changeLovelaces.toString()} ex_head=${GOLDEN_INCREMENT_EX_UNITS_HEAD_MEM}/${GOLDEN_INCREMENT_EX_UNITS_HEAD_STEPS} ` +
      `ex_deposit=${GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_MEM}/${GOLDEN_INCREMENT_EX_UNITS_DEPOSIT_STEPS} ok=true`,
  );
});

// ---------------------------------------------------------------------------
// 2. Decrement
// ---------------------------------------------------------------------------

test("decrement: datum/redeemer golden, output value/address goldens, exUnits", () => {
  const fx = decrementFixture();
  const artifacts = hydraScriptArtifacts();
  const headReference = mkHeadReference(artifacts);

  const expectedAccumulatorHash = getAccumulatorHash(fx.snapshot.accumulator, fx.crs);
  const appliedAccumulatorHash = getAccumulatorHash(fx.snapshot.appliedAccumulator, fx.crs);
  const expectedCommitHash = commitOutputsHash(fx.snapshot.utxoToCommit, fx.snapshot.depositTxId);
  const expectedHeadDatum = decrementHeadDatum({
    seedTxIn: SEED,
    policyId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    version: SNAPSHOT_NUMBER,
    accumulatorHash: expectedAccumulatorHash,
    headAdaOverhead: HEAD_ADA_OVERHEAD,
  });
  expect(hex(new Uint8Array(dataToCbor(expectedHeadDatum)))).toBe(GOLDEN_DECREMENT_DATUM_HEX);

  const expectedRedeemerCbor = decrementRedeemerCbor({
    signatures: fx.signatures,
    snapshotNumber: fx.snapshot.number,
    numberOfDecommitOutputs: BigInt(fx.snapshot.utxoToDecommit!.length),
    appliedAccumulatorHash,
    commitOutputsHash: expectedCommitHash,
  });
  expect(hex(expectedRedeemerCbor)).toBe(GOLDEN_DECREMENT_REDEEMER_HEX);

  const result = buildDecrementTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headReference,
    seedTxIn: SEED,
    headId: HEAD_ID_BYTES,
    headParameters: HEAD_PARAMETERS,
    headInput: fx.headInput,
    snapshot: fx.snapshot,
    signatures: fx.signatures,
    participantSigner: PARTICIPANTS[0]!.bytes,
    utxos: [mkWalletInput()],
    changeAddress: CHANGE_ADDR,
  });

  // Acceptance 1: datum/redeemer golden.
  expect(hex(result.headDatumCbor)).toBe(GOLDEN_DECREMENT_DATUM_HEX);
  expect(hex(result.redeemerCbor)).toBe(GOLDEN_DECREMENT_REDEEMER_HEX);

  // Acceptance 3: decrement outputs pay the decommit UTxOs in TxIn order with
  // golden value/address (dcA sorted before dcB despite the unsorted snapshot).
  expect(result.decommitOutputs.length).toBe(2);
  expect(result.tx.body.outputs.length).toBe(4); // head + 2 decommit + change
  expect(result.tx.body.outputs[0]!.address.toString()).toBe(HEAD_ADDRESS.toString());
  expect(result.tx.body.outputs[0]!.value.toJson()).toEqual(result.headOutputValue.toJson());
  expect(result.headOutputValue.toJson()).toEqual(
    Value.sub(fx.headInput.resolved.value, result.decommittedValue).toJson(),
  );

  const outA = result.tx.body.outputs[1]!;
  const outB = result.tx.body.outputs[2]!;
  expect(outA.address.toString()).toBe(GOLDEN_DECOMMIT_A_ADDRESS);
  expect(outB.address.toString()).toBe(GOLDEN_DECOMMIT_B_ADDRESS);
  expect(outA.value.lovelaces).toBe(1_250_000n);
  expect(outA.value.get(POLICY_TOK_HEX, ASSET_NAME_TOK)).toBe(2n);
  expect(outB.value.lovelaces).toBe(2_100_000n);
  expect(outB.datum).toBeInstanceOf(DataConstr);
  expect(hex(new Uint8Array(dataToCbor(outB.datum as DataConstr)))).toBe(
    hex(new Uint8Array(dataToCbor(fx.decommit[1]!.resolved.datum as DataConstr))),
  );
  expect(outA.address.toString()).toBe(DECOMMIT_ADDR.toString());
  expect(outB.address.toString()).toBe(OTHER_ADDR.toString());
  expect(result.tx.body.outputs[3]!.address.toString()).toBe(CHANGE_ADDR.toString());
  expect(result.tx.body.outputs[3]!.value.lovelaces).toBe(GOLDEN_DECREMENT_CHANGE);

  // Body invariants / metadata.
  expect(result.tx.body.inputs.map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`)).toContain(
    HEAD_INPUT.toString(),
  );
  expect(result.tx.body.ttl).toBeUndefined();
  expect(result.tx.body.validityIntervalStart).toBeUndefined();
  expect((result.tx.body.refInputs ?? []).map((i) => `${i.utxoRef.id.toString()}#${i.utxoRef.index}`)).toEqual([
    HEAD_REF.toString(),
  ]);
  expect(result.tx.body.requiredSigners?.map((h) => h.toString().toLowerCase())).toEqual([
    PARTICIPANTS[0]!.toHex(),
  ]);
  expect(result.tx.body.fee).toBe(GOLDEN_DECREMENT_FEE);
  const meta = (result.tx.auxiliaryData as unknown as {
    metadata?: { metadata?: Record<string, { text?: string }> };
  })?.metadata?.metadata;
  expect(meta?.["55555"]?.text).toBe(HYDRA_DECREMENT_TX_NAME);
  expect(HYDRA_DECREMENT_TX_NAME).toBe("HydraV2/DecrementTx");

  // Redeemer shape: Decrement wraps DecrementRedeemer with numberOfDecommitOutputs=2.
  expect(result.exUnits).toEqual([
    {
      tag: 0,
      index: 0,
      mem: GOLDEN_DECREMENT_EX_UNITS_MEM,
      steps: GOLDEN_DECREMENT_EX_UNITS_STEPS,
    },
  ]);
  expect(result.totalExUnitsMem).toBe(GOLDEN_DECREMENT_EX_UNITS_MEM);
  expect(result.totalExUnitsSteps).toBe(GOLDEN_DECREMENT_EX_UNITS_STEPS);
  const redeemers = result.tx.witnesses.redeemers ?? [];
  expect(redeemers.length).toBe(1);
  expect(hex(new Uint8Array(dataToCbor(redeemers[0]!.data as DataConstr)))).toBe(
    GOLDEN_DECREMENT_REDEEMER_HEX,
  );
  expect((result.tx.witnesses.plutusV3Scripts ?? []).length).toBe(0);

  // Acceptance: sizes match golden, round-trip decodes.
  expect(result.bodySize).toBe(GOLDEN_DECREMENT_BODY_BYTES);
  expect(result.txSize).toBe(GOLDEN_DECREMENT_TX_BYTES);
  const decoded = Tx.fromCbor(result.txBytes);
  expect(decoded.body.hash.toString().toLowerCase()).toBe(
    result.tx.body.hash.toString().toLowerCase(),
  );
  expect(decoded.body.outputs.length).toBe(4);

  console.log(
    `event=decrement_golden datum_bytes=${result.headDatumCbor.length} redeemer_bytes=${result.redeemerCbor.length} ` +
      `body_bytes=${result.bodySize} tx_bytes=${result.txSize} fee=${result.fee.toString()} ` +
      `change=${result.changeLovelaces.toString()} ex_head=${GOLDEN_DECREMENT_EX_UNITS_MEM}/${GOLDEN_DECREMENT_EX_UNITS_STEPS} ok=true`,
  );
});
