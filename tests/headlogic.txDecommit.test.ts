/**
 * Slice 23 gate — HeadLogic L2 transactions + decommit rules + ledger binding.
 *
 * Ported Haskell rule cases (cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525,
 * hydra-node 2.5.0, pinned local checkout because slice research URLs 404):
 *   - Hydra/HeadLogic/Rules/Transactions.hs
 *   - Hydra/HeadLogic/Rules/Decommit.hs
 *   - Hydra/HeadLogic/Rules/Client/Decommit.hs
 *   - Hydra/HeadLogic/Rules/Network/ReqTx.hs + ReqDec.hs
 *   - Hydra/HeadLogic/Rules/Network/AckSn.hs (PublishIncrementalEffects decrement)
 *   - Hydra/Ledger/Cardano.hs (applyTx -> ValidationError)
 *
 * Acceptance coverage:
 *   1. ported cases match pinned JSON goldens (`outcomeToJson`), invalid txs
 *      reject with the named ledger rule (`<rule>: <message>`), decommit
 *      pending -> confirmed transitions equal golden;
 *   2. no IO imports in the rules modules (source check below).
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CborPositiveRational } from "@harmoniclabs/cbor";
import {
  Address,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  TxOutRef,
  UTxO,
  Value,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";
import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  type HydraSigningKey,
  Party,
} from "../src/crypto/hydraKeys";
import { signSnapshot } from "../src/crypto/snapshotSignature";
import { loadCRS } from "../src/accumulator/crs";
import { loadHydraCostModelGenesisFile, type HydraLedgerEnv } from "../src/ledger/params";
import { snapshot, type Snapshot } from "../src/wire/snapshot";
import {
  HeadId,
  type HeadParameters,
  type MultiSignature,
  type Signature,
  type Tx,
  type TxId,
} from "../src/wire/headTypes";
import type { Message } from "../src/wire/messages";
import {
  maximumSnapshotLimits,
  OnChainId,
  HeadSeed,
  utcTime,
  type ChainSlot,
  type ClientInput,
  type Effect,
  type Input,
  type Outcome,
  type PendingDeposits,
  type SnapshotLimits,
} from "../src/headLogic/types";
import {
  emptyCoordinatedHeadState,
  getSnapshot,
  type CoordinatedHeadState,
  type HeadState,
  type NodeState,
  type SeenSnapshot,
} from "../src/headLogic/state";
import { decodeLedgerTx } from "../src/ledger/applyTx";
import { producedUTxO, type RuleEnvironment } from "../src/headLogic/openSnapshot";
import {
  interpretInput,
  mkInterpreterConfig,
  outcomeToJson,
  type InterpreterConfig,
} from "../src/headLogic/interpreter";
import {
  applyLedgerTx,
  applyTransactionsProgram,
  checkTransactionOutputs,
  decrementEffectFrom,
  evaluateTxProgram,
  ledgerTransactionApplication,
  pruneTransactions,
  validateDecommit,
  validateTransaction,
  type DecommitAdmissionResult,
} from "../src/headLogic/txDecommit";

const ROOT = join(import.meta.dir, "..");

// ---------------------------------------------------------------------------
// Golden capture (first run prints; embedded below once verified)
// ---------------------------------------------------------------------------
const GOLDENS: Record<string, string> = {
  newtx_client: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqTx","transaction":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e84800200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840de5142e6aaf7310df151f13bc23eff3823d15caedfcd83ad117d641a88e0fd668ca032de1171ec0076f77d1f591ebf3a2b3b393dbff7125b064e2fab9604dc0af5f6"}}}]}`,
  reqtx_valid: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e84800200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840de5142e6aaf7310df151f13bc23eff3823d15caedfcd83ad117d641a88e0fd668ca032de1171ec0076f77d1f591ebf3a2b3b393dbff7125b064e2fab9604dc0af5f6"}},{"tag":"TransactionAppliedToLocalUTxO","headId":"1111111111111111111111111111111111111111111111111111111111111111","tx":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e84800200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840de5142e6aaf7310df151f13bc23eff3823d15caedfcd83ad117d641a88e0fd668ca032de1171ec0076f77d1f591ebf3a2b3b393dbff7125b064e2fab9604dc0af5f6"}},{"tag":"SnapshotRequestDecided","snapshotNumber":1}],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqSn","snapshotVersion":"0","snapshotNumber":"1","transactionIds":["e0120ea2819dffafb45c0fc22089808d3060d12afbbc0daecc51b8558c8dc67b"],"decommitTx":null,"depositTxId":null}}]}`,
  reqtx_unbalanced_wait: String.raw`{"outcome":"Wait","reason":{"tag":"WaitOnNotApplicableTx","validationError":{"reason":"unbalanced_value: value not conserved: lovelace: consumed 2000000 ≠ produced 1500000"}},"stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a0016e3600200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840bd939091cbe0ed855efdb85ff8e9c71c73962e66b20f34bb6dc35d6b73cd27dbeaad8a11f49a45c4dff098e8732bf25e7db5d599a677777f7f7afb60ee1cb607f5f6"}}]}`,
  reqtx_unbalanced_ttl0: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a0016e3600200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840bd939091cbe0ed855efdb85ff8e9c71c73962e66b20f34bb6dc35d6b73cd27dbeaad8a11f49a45c4dff098e8732bf25e7db5d599a677777f7f7afb60ee1cb607f5f6"}},{"tag":"TxInvalid","headId":"1111111111111111111111111111111111111111111111111111111111111111","utxo":[{"refCbor":"825820414141414141414141414141414141414141414141414141414141414141414100","outCbor":"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480"}],"transaction":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a0016e3600200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840bd939091cbe0ed855efdb85ff8e9c71c73962e66b20f34bb6dc35d6b73cd27dbeaad8a11f49a45c4dff098e8732bf25e7db5d599a677777f7f7afb60ee1cb607f5f6"},"validationError":{"reason":"unbalanced_value: value not conserved: lovelace: consumed 2000000 ≠ produced 1500000"}}],"effects":[]}`,
  client_decommit_valid: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqDec","transaction":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e84800200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840de5142e6aaf7310df151f13bc23eff3823d15caedfcd83ad117d641a88e0fd668ca032de1171ec0076f77d1f591ebf3a2b3b393dbff7125b064e2fab9604dc0af5f6"}}}]}`,
  client_decommit_invalid: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"DecommitInvalid","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTx":{"cborHex":"84a30081825820999999999999999999999999999999999999999999999999999999999999999900018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a000f42400200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840924bb3b0c6f2d38e25a302889c18321a3de757d37ff9c5c2a2a11ec277f5775f7ab885a4915cd76610bbed4739ca269db31ad44e0e1851f1fd65b5b97261150df5f6"},"decommitInvalidReason":{"tag":"DecommitTxInvalid","localUTxO":[{"refCbor":"825820414141414141414141414141414141414141414141414141414141414141414100","outCbor":"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480"}],"validationError":{"reason":"unknown_input: BadInputsUTxO: spends 1 input(s) not in the UTxO set: 9999999999999999999999999999999999999999999999999999999999999999#0"}}}],"effects":[]}`,
  client_decommit_already_in_flight: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"DecommitInvalid","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTx":{"cborHex":"84a30081825820e0120ea2819dffafb45c0fc22089808d3060d12afbbc0daecc51b8558c8dc67b00018182581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e84800200a10081825820fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f6185840cc95348089b75a44f56b4ce20ab309a8a9aacd8194e93151f820b879ac791d7e5524ded8bbd7cc9d287b9fa7f9b9ef9b43ef71e9fbdf1551ebfc59ad0fdea10cf5f6"},"decommitInvalidReason":{"tag":"DecommitAlreadyInFlight","otherDecommitTxId":"e0120ea2819dffafb45c0fc22089808d3060d12afbbc0daecc51b8558c8dc67b"}}],"effects":[]}`,
  reqdec_pending_recorded: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"DecommitRecorded","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTx":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e84800200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840de5142e6aaf7310df151f13bc23eff3823d15caedfcd83ad117d641a88e0fd668ca032de1171ec0076f77d1f591ebf3a2b3b393dbff7125b064e2fab9604dc0af5f6"}}],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqSn","snapshotVersion":"0","snapshotNumber":"1","transactionIds":[],"decommitTx":{"cborHex":"84a30081825820414141414141414141414141414141414141414141414141414141414141414100018182581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e84800200a10081825820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c5840de5142e6aaf7310df151f13bc23eff3823d15caedfcd83ad117d641a88e0fd668ca032de1171ec0076f77d1f591ebf3a2b3b393dbff7125b064e2fab9604dc0af5f6"},"depositTxId":null}}]}`,
  acksn_decrement_confirmed: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"b9a8199f2a11253033124e0d8a95bd07edd3353438e4e801ba8d9cd26c44296c"},"signature":"d6b95685a96aa3142fb4214d2785fff6c1ee82ac960656cc86d5df73deaa3d1d7c7c11ae6d35b86984525fbd8d4fbe4e2b1343610b70353757e40bfaef69c705"},{"tag":"SnapshotConfirmed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshot":null,"signatures":{"multiSignature":["6e7faa4a5788dbbf468a4fb4504285a7d4738fbaa3dab7053ff80fc2673b3e03c61520b791b792903d609b7e7a13e7f65506335139283df853b6acddfdab210c","d94ab180dd3edd38dcf3bd9654199cc8be41091c81f3b1c83c297e99677442738bb2ee6b0aa21ee327e2f84344cac0f7e68fd650502653ccdaa95e097567c606","d6b95685a96aa3142fb4214d2785fff6c1ee82ac960656cc86d5df73deaa3d1d7c7c11ae6d35b86984525fbd8d4fbe4e2b1343610b70353757e40bfaef69c705"]}},{"tag":"DecommitApproved","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTxId":"e0120ea2819dffafb45c0fc22089808d3060d12afbbc0daecc51b8558c8dc67b","utxoToDecommit":[{"refCbor":"825820e0120ea2819dffafb45c0fc22089808d3060d12afbbc0daecc51b8558c8dc67b00","outCbor":"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480"}]}],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"DecrementTx","headSeed":"2222222222222222222222222222222222222222222222222222222222222222","headId":"1111111111111111111111111111111111111111111111111111111111111111","headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"ccb6fb5538a7517cd37982cd6578e5e2edfc19b51ff153a14680e5b0923e24e3"},{"vkey":"e8ba582be6160bb14f3adb0a967e05aaf5ba942f4c053086e7fc413086d027c1"},{"vkey":"b9a8199f2a11253033124e0d8a95bd07edd3353438e4e801ba8d9cd26c44296c"}]},"decrementingSnapshot":{"tag":"ConfirmedSnapshot","snapshot":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","version":0,"number":1,"confirmed":[],"utxo":[{"refCbor":"825820414141414141414141414141414141414141414141414141414141414141414100","outCbor":"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480"}],"utxoToCommit":null,"depositTxId":null,"utxoToDecommit":[{"refCbor":"825820e0120ea2819dffafb45c0fc22089808d3060d12afbbc0daecc51b8558c8dc67b00","outCbor":"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480"}]},"signatures":{"multiSignature":["6e7faa4a5788dbbf468a4fb4504285a7d4738fbaa3dab7053ff80fc2673b3e03c61520b791b792903d609b7e7a13e7f65506335139283df853b6acddfdab210c","d94ab180dd3edd38dcf3bd9654199cc8be41091c81f3b1c83c297e99677442738bb2ee6b0aa21ee327e2f84344cac0f7e68fd650502653ccdaa95e097567c606","d6b95685a96aa3142fb4214d2785fff6c1ee82ac960656cc86d5df73deaa3d1d7c7c11ae6d35b86984525fbd8d4fbe4e2b1343610b70353757e40bfaef69c705"]}}}}]}`,
};

function checkGolden(name: string, outcome: Outcome): void {
  const json = JSON.stringify(outcomeToJson(outcome));
  const pinned = GOLDENS[name];
  if (pinned === undefined) {
    console.log(`GOLDEN_OUT ${name} ${JSON.stringify(json)}`);
    return;
  }
  expect(json).toBe(pinned);
}

// ---------------------------------------------------------------------------
// Ledger env (Hydra zero-fee protocol params, slice 10 / tests/applytx.phase1)
// ---------------------------------------------------------------------------
const VENDORED_GENESIS_PATH = join(ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json");
const V3_COST_MODEL = loadHydraCostModelGenesisFile(VENDORED_GENESIS_PATH);
const zeroRational = () => new CborPositiveRational(0, 1);

const HYDRA_PP = {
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
} as unknown as ProtocolParameters;

const HYDRA_ENV: HydraLedgerEnv = {
  ledgerSlotNo: 0,
  ledgerIx: 0,
  ledgerAccount: { treasury: 0n, reserves: 0n },
  ledgerPp: HYDRA_PP,
  ledgerEpochNo: null,
};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const crs = loadCRS();
const aliceSk = generateSigningKey("alice-23-tx-decommit");
const bobSk = generateSigningKey("bob-23-tx-decommit");
const carolSk = generateSigningKey("carol-23-tx-decommit");
const alice = deriveParty(aliceSk);
const bob = deriveParty(bobSk);
const carol = deriveParty(carolSk);
const parties: readonly Party[] = [alice, bob, carol];
const signingKeys: readonly HydraSigningKey[] = [aliceSk, bobSk, carolSk];

const HEAD_ID = HeadId.fromHex("11".repeat(32));
const HEAD_SEED = HeadSeed.fromHex("22".repeat(32));
const parameters: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 3_600_000_000_000_000n,
  parties,
};

const CHAIN_TIME = { currentSlot: 0n, currentChainTime: utcTime(1970, 1, 0n), drift: 0n } as const;
const CHAIN_STATE = { spendableUTxO: [], recordedAt: null } as const;

const SEED_A = new Uint8Array(32).fill(7);
const PUB_A = deriveEd25519PublicKey_sync(SEED_A);
const KH_A = new Uint8Array(blake2b_224(PUB_A));
const ADDR_A = Address.testnet(Credential.keyHash(KH_A));
const SEED_B = new Uint8Array(32).fill(9);
const PUB_B = deriveEd25519PublicKey_sync(SEED_B);
const KH_B = new Uint8Array(blake2b_224(PUB_B));
const ADDR_B = Address.testnet(Credential.keyHash(KH_B));

const lovelace = (q: bigint) => Value.lovelaces(q);
const outA = (q: bigint) => new ConwayTxOut({ address: ADDR_A, value: lovelace(q) });
const outB = (q: bigint) => new ConwayTxOut({ address: ADDR_B, value: lovelace(q) });

function refOf(seedByte: number, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(seedByte)), index });
}

function entry(ref: TxOutRef, resolved: ConwayTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: resolved as unknown as UTxO["resolved"] });
}

function buildTx(
  inputs: readonly { ref: TxOutRef; resolved: ConwayTxOut }[],
  outputs: readonly ConwayTxOut[],
  options: { readonly sign?: boolean; readonly seed?: Uint8Array; readonly fee?: bigint } = {},
): Tx {
  const body = new ConwayTxBody({
    inputs: inputs.map((i) => new ConwayUTxO({ utxoRef: i.ref, resolved: i.resolved })) as unknown as [
      ConwayUTxO,
      ...ConwayUTxO[],
    ],
    outputs: [...outputs],
    fee: options.fee ?? 0n,
  });
  const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
  if (options.sign !== false) tx.signWith(options.seed ?? SEED_A);
  return tx.toCborBytes();
}

function txIdBytes(tx: Tx): TxId {
  const produced = producedUTxO(tx);
  const first = produced[0];
  if (first !== undefined) {
    const ref = first.utxoRef as unknown as { id: { toHex?: () => string }; toString(): string };
    const idHex = ref.id?.toHex?.();
    if (idHex !== undefined) return hexToBytes(idHex, "txId");
    const text = ref.toString();
    return hexToBytes(text.slice(0, text.lastIndexOf("#")), "txId");
  }
  // Fallback for output-less txs: decode the tx id from CBOR.
  return hexToBytes(decodeLedgerTx(tx).txId, "txId");
}

// Scenario (Test.Hydra.HeadLogic.Scenario analog): initial open head holds one
// 2 ADA output owned by KH_A; tx1: init -> 2 ADA to KH_B; tx2: tx1 -> 2 ADA to KH_A.
const INIT_OUT = outA(2_000_000n);
const INIT_REF = refOf(0x41);
const INIT_ENTRY = entry(INIT_REF, INIT_OUT);
const tx1 = buildTx([{ ref: INIT_REF, resolved: INIT_OUT }], [outB(2_000_000n)]);
const tx1Id = txIdBytes(tx1);
const OUT1_ENTRY = producedUTxO(tx1)[0]!;

const tx2 = buildTx(
  [{ ref: OUT1_ENTRY.utxoRef as TxOutRef, resolved: (OUT1_ENTRY as unknown as { resolved: ConwayTxOut }).resolved }],
  [outA(2_000_000n)],
  { seed: SEED_B },
);
const tx2Id = txIdBytes(tx2);
const OUT2_ENTRY = producedUTxO(tx2)[0]!;

// Missing input (not in the open head) and unbalanced output fixtures.
const MISSING_OUT = outA(1_000_000n);
const txUnknown = buildTx([{ ref: refOf(0x99), resolved: MISSING_OUT }], [outB(1_000_000n)]);
const txUnbalanced = buildTx([{ ref: INIT_REF, resolved: INIT_OUT }], [outB(1_500_000n)]);

// Two-output tx (capacity overflow when limit < 2) and output-less tx (fake ledger).
const txDouble = buildTx([{ ref: INIT_REF, resolved: INIT_OUT }], [outB(1_000_000n), outB(1_000_000n)]);
const txNoOutputs = buildTx([{ ref: INIT_REF, resolved: INIT_OUT }], []);

function sig(sk: HydraSigningKey, snap: Snapshot): Signature {
  return signSnapshot(sk, snap, crs);
}

function multiSig(snap: Snapshot): MultiSignature {
  return { signatures: parties.map((_, i) => sig(signingKeys[i]!, snap)) };
}

function signatories(ordered: readonly [Party, Signature][]): ReadonlyMap<string, Signature> {
  return new Map(ordered.map(([p, s]) => [p.vkey, s]));
}

const initialSnapshot: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 0n,
  confirmed: [],
  utxo: [INIT_ENTRY],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});

const initialConfirmed = {
  kind: "ConfirmedSnapshot" as const,
  snapshot: initialSnapshot,
  signatures: multiSig(initialSnapshot),
};

function baseChs(overrides: Partial<CoordinatedHeadState> = {}): CoordinatedHeadState {
  return {
    ...emptyCoordinatedHeadState(HEAD_ID),
    localUTxO: [INIT_ENTRY],
    confirmedSnapshot: initialConfirmed,
    seenSnapshot: { kind: "NoSeenSnapshot" },
    ...overrides,
  };
}

function openHead(overrides: Partial<CoordinatedHeadState> = {}): HeadState {
  return {
    kind: "Open",
    state: {
      kind: "OpenState",
      parameters,
      coordinatedHeadState: baseChs(overrides),
      chainState: CHAIN_STATE,
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
    },
  };
}

function nodeState(head: HeadState): NodeState {
  return { kind: "NodeInSync", headState: head, deposits: new Map(), chainPointTime: CHAIN_TIME };
}

function makeEnv(partyIndex = 0): RuleEnvironment {
  const party = parties[partyIndex]!;
  return {
    snapshotLimits: maximumSnapshotLimits,
    party,
    otherParties: parties.filter((p) => p.vkey !== party.vkey),
    participants: [OnChainId.fromHex("a0".repeat(32)), OnChainId.fromHex("b0".repeat(32))],
    contestationPeriod: parameters.contestationPeriod,
    depositPeriod: parameters.depositPeriod,
    configuredPeers: "alice@127.0.0.1:6001,bob@127.0.0.1:6002,carol@127.0.0.1:6003",
  };
}

function configFor(sk: HydraSigningKey = aliceSk): InterpreterConfig {
  return mkInterpreterConfig({
    signingKey: sk,
    party: deriveParty(sk),
    transactionApplication: ledgerTransactionApplication(HYDRA_ENV),
    crs,
  });
}

function client(ci: ClientInput): Input {
  return { kind: "ClientInput", clientInput: ci };
}

function network(ttl: bigint, sender: Party, msg: Message): Input {
  return { kind: "NetworkInput", ttl, networkEvent: { kind: "ReceivedMessage", sender, msg } };
}

// ---------------------------------------------------------------------------
// 1. Ledger adapter: applyTx (slice 11/12) -> ApplyOutcome with named rule
// ---------------------------------------------------------------------------

describe("ledger transaction application (Hydra.Ledger.Cardano.applyTx)", () => {
  test("valid tx applies and produces its outputs in the ledger key order", () => {
    const result = applyLedgerTx(0n, [INIT_ENTRY], tx1, HYDRA_ENV);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.rule).toBeNull();
    expect(result.utxo.length).toBe(1);
    expect(result.utxo[0]!.utxoRef.toString()).toBe(`${bytesToHex(tx1Id)}#0`);
    expect((result.utxo[0] as unknown as { resolved: { value: Value } }).resolved.value.lovelaces).toBe(
      2_000_000n,
    );
    expect(result.utxo[0]!.utxoRef.toString()).not.toBe(INIT_REF.toString());
  });

  test("unknown input rejects with named rule and unchanged UTxO", () => {
    const result = applyLedgerTx(0n, [INIT_ENTRY], txUnknown, HYDRA_ENV);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.rule).toBe("unknown_input");
    expect(result.error.rule).toBe("unknown_input");
    expect(result.utxo.length).toBe(1);
    expect(result.utxo[0]!.utxoRef.toString()).toBe(INIT_REF.toString());
  });

  test("unbalanced value rejects with named rule unbalanced_value", () => {
    const result = applyLedgerTx(0n, [INIT_ENTRY], txUnbalanced, HYDRA_ENV);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.rule).toBe("unbalanced_value");
  });

  test("ledgerTransactionApplication maps failures to `<rule>: <message>` ValidationError", () => {
    const app = ledgerTransactionApplication(HYDRA_ENV);
    const okOutcome = app(0n, [INIT_ENTRY], tx1);
    expect(okOutcome.ok).toBe(true);
    const badOutcome = app(0n, [INIT_ENTRY], txUnknown);
    expect(badOutcome.ok).toBe(false);
    if (!badOutcome.ok) {
      expect(badOutcome.error.reason.startsWith("unknown_input: ")).toBe(true);
      expect(badOutcome.error.reason.includes("BadInputsUTxO")).toBe(true);
    }
    const unbalanced = app(0n, [INIT_ENTRY], txUnbalanced);
    expect(unbalanced.ok).toBe(false);
    if (!unbalanced.ok) {
      expect(unbalanced.error.reason.startsWith("unbalanced_value: ")).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. L2 tx submission: Client NewTx (ClientPostTx), Network ReqTx
// ---------------------------------------------------------------------------

describe("L2 tx submission (Client NewTx + Rules/Network/ReqTx.hs)", () => {
  test("Client NewTx on open head emits NetworkEffect ReqTx (Client rule)", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "NewTx", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects.length).toBe(1);
      expect(outcome.effects[0]!.kind).toBe("NetworkEffect");
      if (outcome.effects[0]!.kind === "NetworkEffect") {
        expect(outcome.effects[0]!.message).toEqual({ kind: "ReqTx", transaction: tx1 });
      }
    }
    checkGolden("newtx_client", outcome);
  });

  test("leader applies a valid ReqTx through the real ledger and requests snapshot 1", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, bob, { kind: "ReqTx", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
        "TransactionReceived",
        "TransactionAppliedToLocalUTxO",
        "SnapshotRequestDecided",
      ]);
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("NetworkEffect");
      if (eff.kind === "NetworkEffect") {
        expect(eff.message.kind).toBe("ReqSn");
        if (eff.message.kind === "ReqSn") {
          expect(eff.message.transactionIds).toEqual([tx1Id]);
          expect(eff.message.snapshotNumber).toBe(1n);
          expect(eff.message.snapshotVersion).toBe(0n);
          expect(eff.message.decommitTx).toBeNull();
        }
      }
    }
    checkGolden("reqtx_valid", outcome);
  });

  test("invalid ReqTx with ttl > 0 suspends WaitOnNotApplicableTx naming the ledger rule", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, bob, { kind: "ReqTx", transaction: txUnbalanced }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait") {
      expect(outcome.reason.kind).toBe("WaitOnNotApplicableTx");
      if (outcome.reason.kind === "WaitOnNotApplicableTx") {
        expect(outcome.reason.validationError.reason.startsWith("unbalanced_value: ")).toBe(true);
      }
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TransactionReceived"]);
    }
    checkGolden("reqtx_unbalanced_wait", outcome);
  });

  test("ReqTx with an unknown input waits naming unknown_input", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, bob, { kind: "ReqTx", transaction: txUnknown }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait" && outcome.reason.kind === "WaitOnNotApplicableTx") {
      expect(outcome.reason.validationError.reason.startsWith("unknown_input: ")).toBe(true);
    }
  });

  test("expired ReqTx (ttl 0) marks TxInvalid with the named ledger rule", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(0n, bob, { kind: "ReqTx", transaction: txUnbalanced }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TransactionReceived", "TxInvalid"]);
      const invalid = outcome.stateChanges[1]!;
      if (invalid.kind === "TxInvalid") {
        expect(invalid.validationError.reason.startsWith("unbalanced_value: ")).toBe(true);
      }
    }
    checkGolden("reqtx_unbalanced_ttl0", outcome);
  });
});

// ---------------------------------------------------------------------------
// 3. Transactions.hs helpers: checkTransactionOutputs / validateTransaction /
//    applyTransactionsProgram / pruneTransactions
// ---------------------------------------------------------------------------

describe("Rules/Transactions.hs helpers (real ledger application)", () => {
  test("checkTransactionOutputs rejects a produced name the head already holds", () => {
    expect(checkTransactionOutputs([INIT_ENTRY], tx1)).toBeNull();
    const held = checkTransactionOutputs([INIT_ENTRY, OUT1_ENTRY], tx1);
    expect(held?.reason).toBe("transaction creates an output the head already holds");
  });

  test("validateTransaction applies the ledger only after the collision check", () => {
    const ok = evaluateTxProgram(ledgerTransactionApplication(HYDRA_ENV), validateTransaction("outputs fresh", 0n, [INIT_ENTRY], tx1));
    expect(ok.result?.ok).toBe(true);
    if (ok.result?.ok === true) {
      expect(ok.result.value.tx).toBe(tx1);
      expect(ok.result.value.after.length).toBe(1);
      expect(ok.result.value.after[0]!.utxoRef.toString()).toBe(`${bytesToHex(tx1Id)}#0`);
    }
    expect(ok.trace.some((s) => s.kind === "BooleanTraced" && s.answer === true)).toBe(true);

    // Collision: stops before ApplyTransaction (no LedgerApplied trace step).
    const collided = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateTransaction("outputs fresh", 0n, [INIT_ENTRY, OUT1_ENTRY], tx1),
    );
    expect(collided.result?.ok).toBe(false);
    if (collided.result?.ok === false) {
      expect(collided.result.error.reason).toBe("transaction creates an output the head already holds");
    }
    expect(collided.trace.some((s) => s.kind === "LedgerApplied")).toBe(false);

    // Ledger failure keeps the named rule.
    const bad = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateTransaction("outputs fresh", 0n, [INIT_ENTRY], txUnbalanced),
    );
    expect(bad.result?.ok).toBe(false);
    if (bad.result?.ok === false) {
      expect(bad.result.error.reason.startsWith("unbalanced_value: ")).toBe(true);
    }
    expect(bad.trace.some((s) => s.kind === "LedgerApplied" && s.ok === false)).toBe(true);
  });

  test("applyTransactionsProgram chains txs in order and stops at the first invalid", () => {
    const chained = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      applyTransactionsProgram(0n, [INIT_ENTRY], [tx1, tx2]),
    );
    expect(chained.result?.ok).toBe(true);
    if (chained.result?.ok === true) {
      expect(chained.result.utxo.length).toBe(1);
      expect(chained.result.utxo[0]!.utxoRef.toString()).toBe(`${bytesToHex(tx2Id)}#0`);
    }

    const stopped = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      applyTransactionsProgram(0n, [INIT_ENTRY], [tx1, txUnknown, tx2]),
    );
    expect(stopped.result?.ok).toBe(false);
    if (stopped.result?.ok === false) {
      expect(stopped.result.tx).toBe(txUnknown);
      expect(stopped.result.error.reason.startsWith("unknown_input: ")).toBe(true);
    }
  });

  test("pruneTransactions skips invalid txs and keeps applying ones", () => {
    const kept = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      pruneTransactions(maximumSnapshotLimits, 0n, null, null, [INIT_ENTRY], [txUnknown, tx1]),
    );
    expect(kept.result).toEqual([tx1]);

    const chained = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      pruneTransactions(maximumSnapshotLimits, 0n, null, null, [INIT_ENTRY], [tx1, tx2]),
    );
    expect(chained.result).toEqual([tx1, tx2]);
  });

  test("pruneTransactions drops outputs colliding with the carried deposit (commit)", () => {
    const commit = producedUTxO(tx1);
    const kept = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      pruneTransactions(maximumSnapshotLimits, 0n, commit, null, [INIT_ENTRY], [tx1, tx2]),
    );
    // tx1 collides with carried deposit -> dropped; tx2 then spends a missing input.
    expect(kept.result).toEqual([]);
    expect(
      kept.trace.some((s) => s.kind === "BooleanTraced" && s.label === "pending transaction outputs avoid the carried deposit" && s.answer === false),
    ).toBe(true);

    // tx1 kept while tx2's produced name collides with the carried deposit.
    const commitTx2 = producedUTxO(tx2);
    const partial = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      pruneTransactions(maximumSnapshotLimits, 0n, commitTx2, null, [INIT_ENTRY], [tx1, tx2]),
    );
    expect(partial.result).toEqual([tx1]);
  });

  test("pruneTransactions enforces both fanout alternatives at configured limits", () => {
    const limits: SnapshotLimits = { count: 1 };
    const overLimit = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      pruneTransactions(limits, 0n, null, null, [INIT_ENTRY], [txDouble]),
    );
    expect(overLimit.result).toEqual([]);
    expect(
      overLimit.trace.some((s) => s.kind === "BooleanTraced" && s.label === "pending transaction fits both fanout alternatives" && s.answer === false),
    ).toBe(true);

    // tx1 fits (1 output), txDouble does not (2 outputs) -> only tx1 retained.
    const mixed = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      pruneTransactions(limits, 0n, null, null, [INIT_ENTRY], [tx1, txDouble]),
    );
    expect(mixed.result).toEqual([tx1]);
  });
});

// ---------------------------------------------------------------------------
// 4. Decommit admission + pending -> confirmed decrement transition
// ---------------------------------------------------------------------------

describe("Rules/Decommit.hs admission (real ledger)", () => {
  test("valid decommit admits the tx", () => {
    const chs = baseChs();
    const admitted = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateDecommit(maximumSnapshotLimits, 0n, chs, tx1),
    );
    expect(admitted.rejected).toBe(false);
    expect(admitted.result?.ok).toBe(true);
    if (admitted.result?.ok === true) {
      expect(admitted.result.tx).toBe(tx1);
      expect(admitted.result.after.length).toBe(1);
    }
    expect(
      admitted.trace.some(
        (s) => s.kind === "BooleanTraced" && s.label === "decommit fits local and confirmed capacity" && s.answer === true,
      ),
    ).toBe(true);
  });

  test("decommit already in flight is NotApplicable DecommitAlreadyInFlight", () => {
    const chs = baseChs({ decommitTx: tx1 });
    const refused = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateDecommit(maximumSnapshotLimits, 0n, chs, txUnbalanced),
    );
    expect(refused.result?.ok).toBe(false);
    const res = refused.result as DecommitAdmissionResult;
    if (!res.ok) {
      expect(res.failure.kind).toBe("NotApplicable");
      expect(res.failure.reason.kind).toBe("DecommitAlreadyInFlight");
      if (res.failure.reason.kind === "DecommitAlreadyInFlight") {
        expect(res.failure.reason.otherDecommitTxId).toEqual(tx1Id);
      }
    }
  });

  test("confirmed decommit awaiting settlement is NotApplicable with evidence message", () => {
    const settlingSnapshot = snapshot({
      headId: HEAD_ID,
      version: 1n,
      number: 1n,
      confirmed: [],
      utxo: [INIT_ENTRY],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: [OUT1_ENTRY],
    });
    const chs = baseChs({
      version: 1n,
      confirmedSnapshot: { kind: "ConfirmedSnapshot", snapshot: settlingSnapshot, signatures: multiSig(settlingSnapshot) },
    });
    const refused = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateDecommit(maximumSnapshotLimits, 0n, chs, tx1),
    );
    expect(refused.result?.ok).toBe(false);
    if (refused.result?.ok === false) {
      expect(refused.result.failure.kind).toBe("NotApplicable");
      expect(refused.result.failure.reason.kind).toBe("DecommitTxInvalid");
      if (refused.result.failure.reason.kind === "DecommitTxInvalid") {
        expect(refused.result.failure.reason.validationError.reason).toBe(
          "confirmed decommit awaits settlement",
        );
      }
    }
  });

  test("ledger failure is NotApplicable DecommitTxInvalid naming the rule", () => {
    const chs = baseChs();
    const refused = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateDecommit(maximumSnapshotLimits, 0n, chs, txUnknown),
    );
    expect(refused.result?.ok).toBe(false);
    if (refused.result?.ok === false) {
      expect(refused.result.failure.kind).toBe("NotApplicable");
      expect(refused.result.failure.reason.kind).toBe("DecommitTxInvalid");
      if (refused.result.failure.reason.kind === "DecommitTxInvalid") {
        expect(refused.result.failure.reason.validationError.reason.startsWith("unknown_input: ")).toBe(true);
      }
    }
  });

  test("capacity overflow is Invalid DecommitTxInvalid", () => {
    const chs = baseChs();
    const limits: SnapshotLimits = { count: 0 };
    const refused = evaluateTxProgram(
      ledgerTransactionApplication(HYDRA_ENV),
      validateDecommit(limits, 0n, chs, tx1),
    );
    expect(refused.result?.ok).toBe(false);
    if (refused.result?.ok === false) {
      expect(refused.result.failure.kind).toBe("Invalid");
      expect(refused.result.failure.reason.kind).toBe("DecommitTxInvalid");
      if (refused.result.failure.reason.kind === "DecommitTxInvalid") {
        expect(refused.result.failure.reason.validationError.reason.startsWith("decommit exceeds")).toBe(true);
      }
    }
  });

  test("output-less decommit is Invalid after ledger application (fake ledger)", () => {
    const fakeLedger = ledgerTransactionApplication(HYDRA_ENV);
    const acceptedThenNoOutputs = (slot: ChainSlot, before: readonly UTxO[], tx: Tx) => {
      if (tx === txNoOutputs) return { ok: true as const, utxo: [...before] as UTxO[] };
      return fakeLedger(slot, before, tx);
    };
    const chs = baseChs();
    const refused = evaluateTxProgram(acceptedThenNoOutputs, validateDecommit(maximumSnapshotLimits, 0n, chs, txNoOutputs));
    expect(refused.result?.ok).toBe(false);
    if (refused.result?.ok === false) {
      expect(refused.result.failure.kind).toBe("Invalid");
      expect(refused.result.failure.reason.kind).toBe("DecommitTxInvalid");
      if (refused.result.failure.reason.kind === "DecommitTxInvalid") {
        expect(refused.result.failure.reason.validationError.reason).toBe("decommit transaction has no outputs");
      }
    }
  });
});

describe("decommit pending -> confirmed transition + decrement effect", () => {
  test("Client Decommit (valid) broadcasts ReqDec and does not record pending yet", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "Decommit", decommitTx: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("NetworkEffect");
      if (eff.kind === "NetworkEffect") {
        expect(eff.message).toEqual({ kind: "ReqDec", transaction: tx1 });
      }
    }
    checkGolden("client_decommit_valid", outcome);
  });

  test("Client Decommit (invalid) records DecommitInvalid naming the ledger rule", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "Decommit", decommitTx: txUnknown }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.effects).toEqual([]);
      expect(outcome.stateChanges.length).toBe(1);
      const ev = outcome.stateChanges[0]!;
      expect(ev.kind).toBe("DecommitInvalid");
      if (ev.kind === "DecommitInvalid") {
        expect(ev.decommitInvalidReason.kind).toBe("DecommitTxInvalid");
        if (ev.decommitInvalidReason.kind === "DecommitTxInvalid") {
          expect(ev.decommitInvalidReason.validationError.reason.startsWith("unknown_input: ")).toBe(true);
        }
      }
    }
    checkGolden("client_decommit_invalid", outcome);
  });

  test("Client Decommit while another is in flight records DecommitAlreadyInFlight", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead({ decommitTx: tx1 })),
      input: client({ kind: "Decommit", decommitTx: tx2 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      const ev = outcome.stateChanges[0]!;
      expect(ev.kind).toBe("DecommitInvalid");
      if (ev.kind === "DecommitInvalid") {
        expect(ev.decommitInvalidReason).toEqual({
          kind: "DecommitAlreadyInFlight",
          otherDecommitTxId: tx1Id,
        });
      }
    }
    checkGolden("client_decommit_already_in_flight", outcome);
  });

  test("Network ReqDec records the pending decommit and broadcasts the chained ReqSn", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, alice, { kind: "ReqDec", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DecommitRecorded"]);
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("NetworkEffect");
      if (eff.kind === "NetworkEffect") {
        expect(eff.message.kind).toBe("ReqSn");
        if (eff.message.kind === "ReqSn") {
          expect(eff.message.decommitTx).toBe(tx1);
          expect(eff.message.transactionIds).toEqual([]);
          expect(eff.message.snapshotNumber).toBe(1n);
        }
      }
    }
    checkGolden("reqdec_pending_recorded", outcome);
  });

  test("confirming snapshot promotes pending -> confirmed and emits DecrementTx", () => {
    const decommitSnapshot: Snapshot = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [INIT_ENTRY],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: [OUT1_ENTRY],
    });
    const head = openHead({
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: decommitSnapshot },
        signatories: signatories([
          [alice, sig(aliceSk, decommitSnapshot)],
          [bob, sig(bobSk, decommitSnapshot)],
        ]),
      },
      decommitTx: tx1,
    });
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: sig(carolSk, decommitSnapshot),
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
        "PartySignedSnapshot",
        "SnapshotConfirmed",
        "DecommitApproved",
      ]);
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("OnChainEffect");
      if (eff.kind === "OnChainEffect") {
        expect(eff.postChainTx.kind).toBe("DecrementTx");
        if (eff.postChainTx.kind === "DecrementTx") {
          expect(eff.postChainTx.headId).toEqual(HEAD_ID);
          expect(getSnapshot(eff.postChainTx.decrementingSnapshot).number).toBe(1n);
          expect(eff.postChainTx.decrementingSnapshot.kind).toBe("ConfirmedSnapshot");
          if (eff.postChainTx.decrementingSnapshot.kind === "ConfirmedSnapshot") {
            expect(eff.postChainTx.decrementingSnapshot.signatures.signatures.length).toBe(3);
          }
        }
      }
    }
    checkGolden("acksn_decrement_confirmed", outcome);

    // Pure decrement effect helper matches the AckSn branch exactly.
    const confirming = {
      kind: "ConfirmedSnapshot" as const,
      snapshot: decommitSnapshot,
      signatures: multiSig(decommitSnapshot),
    };
    const eff = decrementEffectFrom(HEAD_SEED, HEAD_ID, parameters, confirming, tx1);
    expect(eff).not.toBeNull();
    expect(eff!.change).toEqual({
      kind: "DecommitApproved",
      headId: HEAD_ID,
      decommitTxId: tx1Id,
      utxoToDecommit: [OUT1_ENTRY],
    });
    expect(eff!.effect).toEqual({
      kind: "OnChainEffect",
      postChainTx: {
        kind: "DecrementTx",
        headSeed: HEAD_SEED,
        headId: HEAD_ID,
        headParameters: parameters,
        decrementingSnapshot: confirming,
      },
    });
    expect(decrementEffectFrom(HEAD_SEED, HEAD_ID, parameters, confirming, null)).toBeNull();
    const noDecommit = decrementEffectFrom(
      HEAD_SEED,
      HEAD_ID,
      parameters,
      { kind: "ConfirmedSnapshot", snapshot: initialSnapshot, signatures: multiSig(initialSnapshot) },
      tx1,
    );
    expect(noDecommit).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 5. No IO in rules (acceptance 2)
// ---------------------------------------------------------------------------

describe("purity: rules modules import no IO", () => {
  const RULE_FILES = [
    "src/headLogic/txDecommit.ts",
    "src/headLogic/openSnapshot.ts",
    "src/headLogic/interpreter.ts",
    "src/headLogic/types.ts",
    "src/headLogic/state.ts",
    "src/headLogic/stateEvent.ts",
  ];
  const IO_IMPORT = /from\s+["'](node:|bun:|fs|os|path|child_process|worker_threads)/;
  const IO_REQUIRE = /require\s*\(/;
  test("no rule module imports node:*/bun:* IO modules", () => {
    for (const file of RULE_FILES) {
      const text = readFileSync(join(ROOT, file), "utf8");
      expect(IO_IMPORT.test(text)).toBe(false);
      expect(IO_REQUIRE.test(text)).toBe(false);
    }
  });
});
