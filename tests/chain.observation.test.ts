/**
 * Slice 37 — chain observation (ChainState + history + rollback) acceptance tests.
 *
 * Golden block fixtures are built deterministically from canonical era classes
 * (Conway & Dijkstra), serialised into block bytes, decoded back through slice
 * 20's `decodeBlockTransactions`, then run through `observeBlock` / `rollBackward`.
 *
 *  - golden block fixtures produce expected ChainInput + ChainState;
 *  - rollback by truncation restores the previous ChainState (and rewinds
 *    pending deposits);
 *  - non-hydra blocks are no-ops (no ChainInput, history + ChainState unchanged);
 *  - Dijkstra Init/Close are observed identically to the Conway golden fields
 *    (block-format tx id excepted) and a Dijkstra continuing head output carrying
 *    a Plutus V4 reference script is dropped by the `hasRequiredOutput` guard;
 *  - the query surface (script registry UTxOs, head state/datum, pending
 *    deposits, pparams, genesis, slot-time conversion inputs) is exercised.
 */
import { test, expect } from "bun:test";
import {
  Address,
  ConwayBlock,
  ConwayHeader,
  ConwayHeaderBody,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxRedeemer,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  DijkstraBlock,
  DijkstraHeader,
  DijkstraHeaderBody,
  DijkstraTx,
  DijkstraTxBody,
  DijkstraTxOut,
  DijkstraTxRedeemer,
  DijkstraTxWitnessSet,
  DijkstraUTxO,
  Hash32,
  PoolOperationalCert,
  ProtocolVersion,
  Script,
  ScriptType,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
  VrfCert,
  type ConwayTxOut as ConwayTxOutClass,
} from "@harmoniclabs/cardano-ledger-ts";
import { CborMap } from "@harmoniclabs/cbor";
import {
  type Data,
  DataB,
  DataConstr,
  DataI,
  DataList,
} from "@harmoniclabs/plutus-data";
import { ExBudget } from "@harmoniclabs/plutus-machine";

import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  type Party,
} from "../src/crypto/hydraKeys";
import {
  OnChainId,
  contestationPeriodToChainMs,
  contestationPeriodToData,
  depositPeriodToChainMs,
  depositPeriodToData,
  partyToChainData,
} from "../src/tx/params";
import {
  HYDRA_HEAD_V2_ASSET_NAME,
  emptyAccumulatorCommitment,
  emptyAccumulatorHash,
  hydraHeadAddress,
} from "../src/tx/init";
import { mkHeadTokenScript, txInToHeadSeed } from "../src/tx/headId";
import { hydraScripts } from "../src/tx/scriptCatalogue";
import { closedDatum, closeRedeemer } from "../src/tx/close";
import { incrementRedeemer } from "../src/tx/increment";
import { decrementRedeemer, serialiseDataOnChain } from "../src/tx/decrement";
import { contestRedeemer } from "../src/tx/contest";
import {
  fanoutRedeemer,
  partialFanoutRedeemer,
} from "../src/tx/fanout";
import { depositDatum, depositRedeemerData, txOutRefToData } from "../src/tx/commitDatum";
import { depositPeriodFromSeconds, type HeadParameters } from "../src/wire/headTypes";
import {
  decodeBlockTransactions,
  decodeHeadState,
  observeHeadTx,
  observationToJson,
  type Network,
  type ObservedTx,
} from "../src/tx/observe";
import {
  chainPointAtGenesis,
  chainStateSlot,
  utcTimeFromPosixMillis,
  type ChainPoint,
  type ChainStateAt,
  type Deposit,
  type TrackedDeposit,
} from "../src/headLogic/types";
import { HeadId } from "../src/wire/headTypes";
import { timeHandle, slotToUtcTime } from "../src/headLogic/closeContest";
import {
  type ChainGenesis,
  chainStateOf,
  chainSlotFromPoint,
  defaultUnsyncedPeriod,
  getKnownUTxO,
  queryChain,
  queryHeadState,
  queryPendingDeposits as queryPendingDepositsNode,
  scriptRegistryUTxO,
  slotChainTime,
  slotPosixMs,
  chainTimeSlot,
  chainTimePosixMs,
  posixMsToChainTime,
  timeHandleOfGenesis,
  findStateTokenOfValue,
  utxoOfThisHead,
} from "../src/chain/chainState";
import {
  currentObservationChainState,
  initialObservationState,
  observationPendingDeposits,
  observeBlock,
  queryObservationChain,
  rollBackward,
} from "../src/chain/observation";
import {
  newHistory,
  pushHistory,
  rollbackToPoint,
  rollbackToSlot,
  currentState,
} from "../src/chain/chainHistory";
import type { ScriptRegistry } from "../src/tx/scriptRegistry";

// ---------------------------------------------------------------------------
// Deterministic fixture (mirrors tests/tx.observe.test.ts)
// ---------------------------------------------------------------------------

const NETWORK: Network = "testnet";
const hex = bytesToHex;

const ST_NAME_BYTES = new TextEncoder().encode(HYDRA_HEAD_V2_ASSET_NAME);
const ADA_OVERHEAD = 2_700_000n;

const SEED_REF = new TxOutRef({ id: new Hash32("ca".repeat(32)), index: 1 });
const HEAD_POLICY = mkHeadTokenScript(SEED_REF);
const HEAD_ID = HEAD_POLICY.hash;
const HEAD_ID_HEX = hex(HEAD_ID);

const PARTY_KEYS = [
  { signingKey: generateSigningKey("alice"), seed: "alice" },
  { signingKey: generateSigningKey("bob"), seed: "bob" },
];
const PARTIES = PARTY_KEYS.map((entry) => deriveParty(entry.signingKey));
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));
const PARTICIPANT_HEX = [...PARTICIPANTS.map((id) => hex(id.bytes))].sort();

const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 10n,
  depositPeriod: depositPeriodFromSeconds(100),
  parties: PARTIES,
};

const HEAD_ADDR = hydraHeadAddress(NETWORK);
const DEPOSIT_ADDR = Address.testnet(
  Credential.script(hydraScripts().catalogue.depositScriptHash),
);
const USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x21)));
const OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));

const HEAD_REF = new TxOutRef({ id: new Hash32("11".repeat(32)), index: 0 });
const DEPOSIT_INPUT_REF = new TxOutRef({ id: new Hash32("22".repeat(32)), index: 0 });
const WALLET_REF = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });
const CRS_REF = new TxOutRef({ id: new Hash32("44".repeat(32)), index: 0 });
const HEAD_REG_REF = new TxOutRef({ id: new Hash32("55".repeat(32)), index: 0 });
const CRS_REG_REF = new TxOutRef({ id: new Hash32("66".repeat(32)), index: 0 });

const SIG_A = new Uint8Array(64).fill(0x41);
const SIG_B = new Uint8Array(64).fill(0x42);

const CLOSE_DEADLINE_MS = 1_900_000_000_000n;
const DEPOSIT_DEADLINE_MS = 1_700_000_000_000n;

const GENESIS: ChainGenesis = {
  systemStartPosixMs: 1_000_000n,
  slotLengthMs: 1000n,
  startSlotNo: 0n,
  networkMagic: 42n,
};
const TIME_HANDLE = timeHandleOfGenesis(GENESIS)!;

function pointOf(slot: bigint, fill: number): ChainPoint {
  return { kind: "ChainPoint", slot, hash: new Uint8Array(32).fill(fill) };
}

function tokensUnderHeadPolicy(): Value {
  const assets = [
    { name: ST_NAME_BYTES, quantity: 1n },
    ...PARTICIPANTS.map((id) => ({ name: id.toAssetName(), quantity: 1n })),
  ];
  return new Value([Value.entry(HEAD_ID_HEX, assets)]);
}

function headOutputValue(): Value {
  return Value.add(tokensUnderHeadPolicy(), Value.lovelaces(ADA_OVERHEAD));
}

function openDatum(version: bigint, overhead = ADA_OVERHEAD): DataConstr {
  return new DataConstr(0n, [
    new DataConstr(0n, [
      txOutRefToData(SEED_REF),
      new DataB(HEAD_ID),
      new DataList(HEAD_PARAMS.parties.map((party) => partyToChainData(party))),
      contestationPeriodToData(contestationPeriodToChainMs(HEAD_PARAMS.contestationPeriod)),
      depositPeriodToData(depositPeriodToChainMs(HEAD_PARAMS.depositPeriod)),
      new DataI(version),
      new DataB(emptyAccumulatorHash()),
      new DataI(overhead),
    ]),
  ]);
}

function closedDatumValue(args: {
  snapshotNumber: bigint;
  contestationDeadlineMs: bigint;
  contesters: readonly Uint8Array[];
}): DataConstr {
  return closedDatum({
    headId: HEAD_ID,
    parties: HEAD_PARAMS.parties,
    contestationPeriodMs: contestationPeriodToChainMs(HEAD_PARAMS.contestationPeriod),
    depositPeriodMs: depositPeriodToChainMs(HEAD_PARAMS.depositPeriod),
    version: 0n,
    snapshotNumber: args.snapshotNumber,
    contesters: args.contesters,
    contestationDeadline: args.contestationDeadlineMs,
    accumulatorCommitment: emptyAccumulatorCommitment(),
    headAdaOverhead: ADA_OVERHEAD,
  });
}

function headConwayOut(datum: Data) {
  return new ConwayTxOut({ address: HEAD_ADDR, value: headOutputValue(), datum } as never);
}

function utxoFromConway(ref: TxOutRef, out: ConwayTxOutClass): UTxO {
  return new UTxO({ utxoRef: ref, resolved: out as never });
}

function utxoFromGeneric(ref: TxOutRef, out: TxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: out as never });
}

function makeConwayHeader(slot: bigint, blockNumber: bigint): ConwayHeader {
  const body = new ConwayHeaderBody({
    blockNumber,
    slot,
    prevHash: new Uint8Array(32).fill(0),
    issuerPubKey: new Uint8Array(32).fill(1),
    vrfPubKey: new Uint8Array(32).fill(2),
    vrfResult: new VrfCert({
      proofHash: new Uint8Array(64).fill(3),
      proof: new Uint8Array(80).fill(4),
    } as never),
    blockBodySize: 100,
    blockBodyHash: new Uint8Array(32).fill(5),
    opCert: new PoolOperationalCert({
      kesPubKey: new Uint8Array(32).fill(6),
      sequenceNumber: 0n,
      kesPeriod: 0n,
      signature: new Uint8Array(64).fill(7),
    }),
    protocolVersion: new ProtocolVersion({ major: 11, minor: 0 }),
  });
  return new ConwayHeader({ body, kesSignature: new Uint8Array(448).fill(8) });
}

function makeDijkstraHeader(slot: bigint, blockNumber: bigint): DijkstraHeader {
  const body = new DijkstraHeaderBody({
    blockNumber,
    slot,
    prevHash: new Uint8Array(32).fill(0),
    issuerPubKey: new Uint8Array(32).fill(1),
    vrfPubKey: new Uint8Array(32).fill(2),
    vrfResult: new VrfCert({
      proofHash: new Uint8Array(64).fill(3),
      proof: new Uint8Array(80).fill(4),
    } as never),
    blockBodySize: 100,
    blockBodyHash: new Uint8Array(32).fill(5),
    opCert: new PoolOperationalCert({
      kesPubKey: new Uint8Array(32).fill(6),
      sequenceNumber: 0n,
      kesPeriod: 0n,
      signature: new Uint8Array(64).fill(7),
    }),
    protocolVersion: new ProtocolVersion({ major: 12, minor: 0 }),
  });
  return new DijkstraHeader({ body, kesSignature: new Uint8Array(448).fill(8) });
}

interface RedeemerSpec {
  readonly tag: 0 | 1;
  readonly index: number;
  readonly data: Data;
}

interface ConwayTxSpec {
  readonly inputs: readonly TxOutRef[];
  readonly outputs: readonly ConwayTxOut[];
  readonly fee?: bigint;
  readonly ttl?: bigint;
  readonly mint?: Value;
  readonly redeemers?: readonly RedeemerSpec[];
}

function makeConwayTx(spec: ConwayTxSpec): ConwayTx {
  const dummy = spec.outputs[0] ?? headConwayOut(openDatum(0n));
  const body = new ConwayTxBody({
    inputs: spec.inputs.map((ref) => new ConwayUTxO({ utxoRef: ref, resolved: dummy })) as never,
    outputs: spec.outputs as never,
    fee: spec.fee ?? 0n,
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.mint !== undefined ? { mint: spec.mint } : {}),
  });
  const redeemers = spec.redeemers?.map(
    (r) =>
      new ConwayTxRedeemer({
        tag: r.tag as never,
        index: r.index,
        data: r.data,
        execUnits: new ExBudget({ cpu: 1n, mem: 1n }),
      }),
  );
  const witnesses = new ConwayTxWitnessSet(
    redeemers !== undefined && redeemers.length > 0 ? { redeemers } : {},
  );
  return new ConwayTx({ body, witnesses, isScriptValid: true } as never);
}

function conwayBlockBytesAt(
  txs: readonly ConwayTx[],
  slot: bigint,
  blockNumber: bigint,
): Uint8Array {
  const block = new ConwayBlock({
    header: makeConwayHeader(slot, blockNumber),
    transactionBodies: txs.map((tx) => tx.body),
    transactionWitnessSets: txs.map((tx) => tx.witnesses),
    auxiliaryDataSet: {},
    invalidTransactions: [],
  } as never);
  return new Uint8Array(block.toCborBytes());
}

function conwayTxIdHex(tx: ConwayTx): string {
  return hex(tx.body.hash.toBuffer());
}

interface DijkstraTxSpec {
  readonly inputs: readonly TxOutRef[];
  readonly outputs: readonly DijkstraTxOut[];
  readonly fee?: bigint;
  readonly ttl?: bigint;
  readonly mint?: Value;
  readonly redeemers?: readonly RedeemerSpec[];
}

function makeDijkstraTx(spec: DijkstraTxSpec): DijkstraTx {
  const dummy =
    spec.outputs[0] ??
    new DijkstraTxOut({ address: USER_ADDR, value: Value.lovelaces(1_000_000n) });
  const body = new DijkstraTxBody({
    inputs: spec.inputs.map((ref) => new DijkstraUTxO({ utxoRef: ref, resolved: dummy })) as never,
    outputs: spec.outputs as never,
    fee: spec.fee ?? 0n,
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.mint !== undefined ? { mint: spec.mint } : {}),
  });
  let witnesses: DijkstraTxWitnessSet;
  if (spec.redeemers !== undefined && spec.redeemers.length > 0) {
    const redeemers = spec.redeemers.map(
      (r) =>
        new DijkstraTxRedeemer({
          tag: r.tag as never,
          index: r.index,
          data: r.data,
          execUnits: new ExBudget({ cpu: 1n, mem: 1n }),
        }),
    );
    const map = new CborMap(redeemers.map((r) => r.toCborMapEntry()));
    const sourceFields = new Array(9).fill(undefined);
    sourceFields[5] = map;
    witnesses = new DijkstraTxWitnessSet(
      { redeemers },
      undefined,
      undefined,
      sourceFields as never,
    );
  } else {
    witnesses = new DijkstraTxWitnessSet({});
  }
  return new DijkstraTx({ body, witnesses, isScriptValid: true } as never);
}

function dijkstraBlockBytesAt(
  txs: readonly DijkstraTx[],
  slot: bigint,
  blockNumber: bigint,
): Uint8Array {
  const block = new DijkstraBlock({
    header: makeDijkstraHeader(slot, blockNumber),
    transactions: txs as never,
    leiosCertificate: null,
    perasCertificate: null,
  } as never);
  return new Uint8Array(block.toCborBytes());
}

// Deposit fixture (one commit is enough for observation + pending deposit).
const COMMIT_A_REF = new TxOutRef({ id: new Hash32("a1".repeat(32)), index: 0 });
const COMMIT_A_OUT = new ConwayTxOut({
  address: USER_ADDR,
  value: Value.lovelaces(2_000_000n),
});
function makeCommit(ref: TxOutRef, out: ConwayTxOut) {
  const preSerializedOutput = new Uint8Array(serialiseDataOnChain(out.toData("v2")));
  const commitData = new DataConstr(0n, [
    txOutRefToData(ref),
    new DataB(new Uint8Array(preSerializedOutput)),
  ]);
  return {
    utxoRef: ref,
    key: `${ref.id.toString().toLowerCase()}#${ref.index}`,
    preSerializedOutput,
    commitData,
  };
}
const COMMITS = [makeCommit(COMMIT_A_REF, COMMIT_A_OUT)];
const DEPOSIT_DATUM = depositDatum({
  headId: HEAD_ID,
  deadline: DEPOSIT_DEADLINE_MS,
  commits: COMMITS,
});
const DEPOSITED_TOTAL = COMMIT_A_OUT.value;
const DEPOSIT_OUT = new ConwayTxOut({
  address: DEPOSIT_ADDR,
  value: DEPOSITED_TOTAL,
  datum: DEPOSIT_DATUM,
});

function hash32(fill: number): Uint8Array {
  return new Uint8Array(32).fill(fill);
}

function makeInitTx(): ConwayTx {
  return makeConwayTx({
    inputs: [SEED_REF],
    outputs: [headConwayOut(openDatum(0n))],
    mint: tokensUnderHeadPolicy(),
  });
}

function makeDepositTx(): ConwayTx {
  const change = new ConwayTxOut({ address: USER_ADDR, value: Value.lovelaces(5_000_000n) });
  return makeConwayTx({
    inputs: [WALLET_REF],
    outputs: [DEPOSIT_OUT, change],
    ttl: 250n,
  });
}

function makeCloseTx(): ConwayTx {
  const closed = closedDatumValue({
    snapshotNumber: 3n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [new Uint8Array(28).fill(0x66)],
  });
  const newHead = headConwayOut(closed);
  const redeemer = closeRedeemer("CloseUsed", {
    signatures: [SIG_A, SIG_B],
    accumulatorHash: hash32(0x11),
    appliedAccumulatorHash: hash32(0x22),
    decommitOutputsHash: hash32(0x33),
    commitOutputsHash: hash32(0x44),
  });
  return makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
}

function makeIncrementTx(): ConwayTx {
  const depRedeemer = incrementRedeemer({
    signatures: [SIG_A],
    snapshotNumber: 1n,
    increment: DEPOSIT_INPUT_REF,
    appliedAccumulatorHash: hash32(0xaa),
    decommitOutputsHash: hash32(0xbb),
  });
  return makeConwayTx({
    inputs: [HEAD_REF, DEPOSIT_INPUT_REF],
    outputs: [headConwayOut(openDatum(1n))],
    redeemers: [{ tag: 0, index: 0, data: depRedeemer }],
  });
}

function initialOpenHeadState(slot: bigint): ChainStateAt {
  return {
    spendableUTxO: [utxoFromConway(HEAD_REF, headConwayOut(openDatum(0n)))],
    recordedAt: pointOf(slot, 0x15),
  };
}

function depositedUtxoKeys(input: { deposited: readonly UTxO[] }): string[] {
  return input.deposited
    .map((entry) => entry.utxoRef.toString().toLowerCase())
    .sort();
}

function spendableKeys(state: ChainStateAt): string[] {
  return [...state.spendableUTxO]
    .map((entry) => entry.utxoRef.toString().toLowerCase())
    .sort();
}

// ---------------------------------------------------------------------------
// 1. Conway Init -> HeadOpened + Open ChainState
// ---------------------------------------------------------------------------

test("Conway golden block: Init fixture -> HeadOpened ChainInput + Open ChainState", () => {
  const initTx = makeInitTx();
  const initTxId = conwayTxIdHex(initTx);
  const point = pointOf(42n, 0xaa);
  const bytes = conwayBlockBytesAt([initTx], 42n, 1n);

  const before = initialObservationState({ network: NETWORK });
  expect(before.history.history.length).toBe(1);
  expect(before.history.history[0]!.recordedAt).toBeNull();

  const result = observeBlock(before, bytes, { point, timeHandle: TIME_HANDLE });
  expect(result.block.era).toBe("conway");
  expect(result.block.slot).toBe(42n);
  expect(result.results.length).toBe(1);
  expect(result.inputs.length).toBe(1);
  expect(result.state.history.history.length).toBe(2);

  const input = result.inputs[0]!;
  expect(input.kind).toBe("HeadOpened");
  const headOpened = input as typeof input & { kind: "HeadOpened" };
  expect(headOpened.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(hex(headOpened.headSeed.bytes)).toBe(hex(txInToHeadSeed(SEED_REF)));
  expect(headOpened.headParameters.contestationPeriod).toBe(10n);
  expect(headOpened.headParameters.depositPeriod).toBe(100_000_000_000_000n);
  expect(headOpened.headParameters.parties.map((p) => p.vkey)).toEqual(
    PARTIES.map((p) => p.vkey),
  );
  expect(headOpened.participants.map((p) => hex(p.bytes)).sort()).toEqual(PARTICIPANT_HEX);
  expect(headOpened.onChainTx.kind).toBe("OnInitTx");
  expect(headOpened.txId).toEqual(hexToBytes(initTxId));
  expect(headOpened.chainPoint).toEqual(point);

  // ChainStateAt after Init: recordedAt = Just point, spendable = produced outputs.
  expect(headOpened.chainState.recordedAt).toEqual(point);
  expect(chainStateSlot(headOpened.chainState)).toBe(42n);
  expect(spendableKeys(headOpened.chainState)).toEqual([`${initTxId}#0`]);
  const produced = headOpened.chainState.spendableUTxO[0]!;
  const producedDatum = decodeHeadState(produced.resolved.datum as Data);
  expect(producedDatum?.kind).toBe("Open");
  expect(headOpened.chainState.spendableUTxO.length).toBe(1);

  // Derived on-chain ChainState (Idle/Open/Closed) is Open with the seed.
  expect(result.chainState.kind).toBe("Open");
  if (result.chainState.kind !== "Open") throw new Error("expected Open");
  expect(result.chainState.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(result.chainState.seedTxIn.toString().toLowerCase()).toBe(
    SEED_REF.toString().toLowerCase(),
  );
  expect(result.chainState.datum.kind).toBe("Open");
  expect(getKnownUTxO(result.chainState).length).toBe(1);

  // Chain events: Observation then Tick with slot-derived chainTime.
  expect(result.chainEvents.length).toBe(2);
  expect(result.chainEvents[0]!.kind).toBe("Observation");
  const tick = result.tick!;
  expect(tick.kind).toBe("Tick");
  expect(tick.chainPoint).toEqual(point);
  expect(tick.chainTime).toEqual(slotToUtcTime(42n, TIME_HANDLE));

  // Queries after Init.
  const query = queryObservationChain(result.state, { genesis: GENESIS });
  expect(query.head?.kind).toBe("Open");
  expect(query.head?.seedTxIn?.toString().toLowerCase()).toBe(
    SEED_REF.toString().toLowerCase(),
  );
  expect(query.head?.headId?.toHex()).toBe(HEAD_ID_HEX);
  expect(query.chainState.kind).toBe("Open");
  expect(query.pendingDeposits.size).toBe(0);
  expect(query.timeHandle).toEqual(TIME_HANDLE);
});

// ---------------------------------------------------------------------------
// 2. Conway Deposit -> DepositObserved + pending deposits
// ---------------------------------------------------------------------------

test("Conway golden block: Deposit fixture -> DepositObserved, pending deposit recorded", () => {
  const depositTx = makeDepositTx();
  const depositTxId = conwayTxIdHex(depositTx);
  const point = pointOf(50n, 0xab);
  const bytes = conwayBlockBytesAt([depositTx], 50n, 2n);

  const before = initialObservationState({ network: NETWORK });
  const result = observeBlock(before, bytes, { point, timeHandle: TIME_HANDLE });
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("DepositObserved");
  const depositObserved = input as typeof input & { kind: "DepositObserved" };
  expect(depositObserved.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(hex(depositObserved.depositTxId)).toBe(depositTxId);
  expect(depositedUtxoKeys(depositObserved)).toEqual([
    `a1`.repeat(32) + `#0`,
  ]);
  expect(depositObserved.createdSlot).toBe(250n);
  expect(depositObserved.created).toEqual(slotToUtcTime(250n, TIME_HANDLE));
  expect(depositObserved.deadlineMs).toBe(DEPOSIT_DEADLINE_MS);
  expect(depositObserved.deadline).toEqual(utcTimeFromPosixMillis(DEPOSIT_DEADLINE_MS));
  expect(depositObserved.onChainTx.kind).toBe("OnDepositTx");
  expect(depositObserved.chainState.recordedAt).toEqual(point);
  expect(spendableKeys(depositObserved.chainState)).toEqual(
    [`${depositTxId}#0`, `${depositTxId}#1`].sort(),
  );

  // Pending deposit query tracks it as Inactive with the same created/deadline.
  const pending = observationPendingDeposits(result.state);
  expect(pending.size).toBe(1);
  const deposit = pending.get(depositTxId.toLowerCase())!;
  expect(deposit.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(deposit.status).toBe("Inactive");
  expect(deposit.created).toEqual(depositObserved.created);
  expect(deposit.deadline).toEqual(depositObserved.deadline);
  expect(depositedUtxoKeys({ deposited: deposit.deposited })).toEqual([
    `a1`.repeat(32) + `#0`,
  ]);
  expect(queryObservationChain(result.state, { genesis: GENESIS }).pendingDeposits.size).toBe(1);
});

// ---------------------------------------------------------------------------
// 3. Conway Close -> CloseObserved + Closed ChainState
// ---------------------------------------------------------------------------

test("Conway golden block: Close fixture -> CloseObserved + Closed ChainState", () => {
  const closeTx = makeCloseTx();
  const closeTxId = conwayTxIdHex(closeTx);
  const initialChain = initialOpenHeadState(15n);
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(30n, 0xbb);
  const bytes = conwayBlockBytesAt([closeTx], 30n, 3n);

  const result = observeBlock(state, bytes, { point, timeHandle: TIME_HANDLE });
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("CloseObserved");
  const closeObserved = input as typeof input & { kind: "CloseObserved" };
  expect(closeObserved.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(closeObserved.snapshotNumber).toBe(3n);
  expect(closeObserved.contestationDeadlineMs).toBe(CLOSE_DEADLINE_MS);
  expect(closeObserved.contestationDeadline).toEqual(
    utcTimeFromPosixMillis(CLOSE_DEADLINE_MS),
  );
  expect(closeObserved.signatures.signatures.map(hex)).toEqual([hex(SIG_A), hex(SIG_B)]);
  expect(closeObserved.onChainTx.kind).toBe("OnCloseTx");

  // Close spends HEAD_REF (removed) and produces the new Closed head output.
  const keys = spendableKeys(closeObserved.chainState);
  expect(keys).toEqual([`${closeTxId}#0`]);
  expect(keys).not.toContain(HEAD_REF.toString().toLowerCase());

  expect(result.chainState.kind).toBe("Closed");
  if (result.chainState.kind !== "Closed") throw new Error("expected Closed");
  expect(result.chainState.variant).toBe("Closed");
  expect(result.chainState.contestationDeadlineMs).toBe(CLOSE_DEADLINE_MS);
  expect(result.chainState.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(result.chainState.seedTxIn).toBeNull();
  expect(result.chainState.closedUTxO.length).toBe(1);

  // Head state/datum query sees the Closed datum; seed is supplied when known.
  const head = queryHeadState(currentObservationChainState(result.state).spendableUTxO)!;
  expect(head.kind).toBe("Closed");
  expect(head.datum.kind).toBe("Closed");
  expect(head.contestationDeadlineMs).toBe(CLOSE_DEADLINE_MS);
  expect(head.seedTxIn).toBeNull();
  const query = queryObservationChain(result.state, {
    genesis: GENESIS,
    seedTxIn: SEED_REF,
  });
  expect(query.chainState.kind).toBe("Closed");
  if (query.chainState.kind !== "Closed") throw new Error("expected Closed");
  expect(query.chainState.seedTxIn?.toString().toLowerCase()).toBe(
    SEED_REF.toString().toLowerCase(),
  );
  expect(query.head?.kind).toBe("Closed");
});

// ---------------------------------------------------------------------------
// 4. Conway Increment -> CommitObserved + consumes (and rollback restores) deposit
// ---------------------------------------------------------------------------

test("Conway golden block: Increment -> CommitObserved, deposit consumed, rollback restores it", () => {
  const incrementTx = makeIncrementTx();
  const incrementTxId = conwayTxIdHex(incrementTx);
  const depositKey = hex(DEPOSIT_INPUT_REF.id.toBuffer());
  const deposit: Deposit = {
    headId: new HeadId(HEAD_ID),
    deposited: [utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT)] as never,
    created: slotToUtcTime(250n, TIME_HANDLE),
    deadline: utcTimeFromPosixMillis(DEPOSIT_DEADLINE_MS),
    status: "Inactive",
  };
  const initialDeposits = new Map<string, TrackedDeposit>([
    [depositKey, { deposit, recordedAt: 5n, consumedAt: null }],
  ]);
  const initialChain: ChainStateAt = {
    spendableUTxO: [
      utxoFromConway(HEAD_REF, headConwayOut(openDatum(0n))),
      utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT),
    ],
    recordedAt: pointOf(10n, 0x10),
  };
  const state = initialObservationState({
    network: NETWORK,
    initialChainState: initialChain,
    initialDeposits,
  });
  expect(observationPendingDeposits(state).size).toBe(1);

  const point = pointOf(20n, 0xcc);
  const bytes = conwayBlockBytesAt([incrementTx], 20n, 4n);
  const result = observeBlock(state, bytes, { point, timeHandle: TIME_HANDLE });
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("CommitObserved");
  const commit = input as typeof input & { kind: "CommitObserved" };
  expect(commit.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(hex(commit.depositTxId)).toBe(depositKey);
  expect(commit.newVersion).toBe(1n);
  expect(commit.snapshotNumber).toBe(1n);
  expect(commit.signatures.signatures.map(hex)).toEqual([hex(SIG_A)]);
  expect(commit.onChainTx.kind).toBe("OnIncrementTx");
  expect(depositedUtxoKeys(commit)).toEqual([`a1`.repeat(32) + `#0`]);

  // Both spent L1 inputs are gone; only the new continuing head output remains.
  expect(spendableKeys(commit.chainState)).toEqual([`${incrementTxId}#0`]);

  // CommitFinalized consumes the pending deposit at slot 20.
  expect(observationPendingDeposits(result.state).size).toBe(0);
  const tracked = result.state.deposits.get(depositKey)!;
  expect(tracked.consumedAt).toBe(20n);
  expect(tracked.deposit.headId.toHex()).toBe(HEAD_ID_HEX);

  // Rollback to slot 10: state restored + consumed deposit resurfaces.
  const rolled = rollBackward(result.state, pointOf(10n, 0x10), { timeHandle: TIME_HANDLE });
  expect(rolled.rollbackSlot).toBe(10n);
  expect(rolled.chainEvent.kind).toBe("Rollback");
  expect(rolled.rolledBackChainState.recordedAt).toEqual(pointOf(10n, 0x10));
  expect(spendableKeys(rolled.rolledBackChainState)).toEqual(
    [
      HEAD_REF.toString().toLowerCase(),
      DEPOSIT_INPUT_REF.toString().toLowerCase(),
    ].sort(),
  );
  expect(rolled.chainState.kind).toBe("Open");
  expect(observationPendingDeposits(rolled.state).size).toBe(1);
  expect(rolled.state.deposits.get(depositKey)!.consumedAt).toBeNull();
});

// ---------------------------------------------------------------------------
// 5. Rollback truncation restores prior state (Init -> Deposit -> rollback)
// ---------------------------------------------------------------------------

test("rollback truncates history: Init -> Deposit -> rollback to Init restores Open state; genesis restores initial", () => {
  const initTx = makeInitTx();
  const initTxId = conwayTxIdHex(initTx);
  const depositTx = makeDepositTx();
  const depositTxId = conwayTxIdHex(depositTx);

  let state = initialObservationState({ network: NETWORK });
  const initPoint = pointOf(10n, 0x1a);
  const initResult = observeBlock(
    state,
    conwayBlockBytesAt([initTx], 10n, 1n),
    { point: initPoint, timeHandle: TIME_HANDLE },
  );
  expect(initResult.inputs.length).toBe(1);
  state = initResult.state;
  const afterInitState = currentObservationChainState(state);
  const afterInitHistory = state.history;
  expect(afterInitHistory.history.length).toBe(2);

  const depositPoint = pointOf(20n, 0x2b);
  const depositResult = observeBlock(
    state,
    conwayBlockBytesAt([depositTx], 20n, 2n),
    { point: depositPoint, timeHandle: TIME_HANDLE },
  );
  expect(depositResult.inputs.length).toBe(1);
  state = depositResult.state;
  expect(state.history.history.length).toBe(3);
  expect(observationPendingDeposits(state).size).toBe(1);
  expect(spendableKeys(currentObservationChainState(state)).sort()).toEqual(
    [initTxId + "#0", depositTxId + "#0", depositTxId + "#1"].sort(),
  );

  // Rollback to the Init block point: Deposit state dropped, Init state restored.
  const rolled = rollBackward(state, initPoint, { timeHandle: TIME_HANDLE });
  expect(rolled.history.history.length).toBe(2);
  expect(rolled.rolledBackChainState.recordedAt).toEqual(initPoint);
  expect(rolled.rolledBackChainState.recordedAt).not.toEqual(depositPoint);
  expect(spendableKeys(rolled.rolledBackChainState)).toEqual([`${initTxId}#0`]);
  expect(observationPendingDeposits(rolled.state).size).toBe(0);
  expect(rolled.chainState.kind).toBe("Open");
  expect(rolled.chainEvent.chainTime).toEqual(slotToUtcTime(10n, TIME_HANDLE));

  // Keep the pre-rollback snapshot for comparison: restored state equals Init state.
  expect(rolled.rolledBackChainState.recordedAt).toEqual(afterInitState.recordedAt);
  expect(spendableKeys(rolled.rolledBackChainState)).toEqual(spendableKeys(afterInitState));

  // Rollback to genesis (ChainPointAtGenesis = slot 0): default initial state.
  const toGenesis = rollBackward(rolled.state, chainPointAtGenesis, {
    timeHandle: TIME_HANDLE,
  });
  expect(toGenesis.rollbackSlot).toBe(0n);
  expect(toGenesis.rolledBackChainState.recordedAt).toBeNull();
  expect(toGenesis.rolledBackChainState.spendableUTxO).toEqual([]);
  expect(toGenesis.rolledBackChainState).toEqual(
    initialObservationState({ network: NETWORK }).history.history[0]!,
  );
  expect(toGenesis.chainState.kind).toBe("Idle");
  expect(toGenesis.chainEvent.chainTime).toEqual(slotToUtcTime(0n, TIME_HANDLE));

  // Direct history wrappers behave the same.
  expect(chainSlotFromPoint(chainPointAtGenesis)).toBe(0n);
  expect(chainSlotFromPoint(initPoint)).toBe(10n);
  const historyAfterClose = pushHistory(
    newHistory({ spendableUTxO: [], recordedAt: initPoint }),
    { spendableUTxO: [], recordedAt: depositPoint },
  );
  expect(currentState(historyAfterClose).recordedAt).toEqual(depositPoint);
  expect(rollbackToSlot(historyAfterClose, 10n).chainState.recordedAt).toEqual(initPoint);
  expect(rollbackToPoint(historyAfterClose, initPoint).chainState.recordedAt).toEqual(initPoint);
});

// ---------------------------------------------------------------------------
// 6. Non-hydra block is a no-op (no ChainInput, no ChainState/history change)
// ---------------------------------------------------------------------------

test("non-hydra block is a no-op: no ChainInput, no history/ChainState change, Tick only", () => {
  const initialChain = initialOpenHeadState(15n);
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const plainTx = makeConwayTx({
    inputs: [WALLET_REF],
    outputs: [new ConwayTxOut({ address: USER_ADDR, value: Value.lovelaces(2_000_000n) })],
  });
  const point = pointOf(60n, 0xdd);
  const bytes = conwayBlockBytesAt([plainTx], 60n, 5n);
  const result = observeBlock(state, bytes, { point, timeHandle: TIME_HANDLE });

  expect(result.block.era).toBe("conway");
  expect(result.results.length).toBe(1);
  expect(result.results[0]!.observation.tag).toBe("NoHeadTx");
  expect(result.results[0]!.input).toBeNull();
  expect(result.results[0]!.onChainTx).toBeNull();
  expect(result.results[0]!.newChainState).toBeNull();
  expect(result.inputs).toEqual([]);
  expect(result.chainEvents.length).toBe(1);
  expect(result.chainEvents[0]!.kind).toBe("Tick");
  expect(result.state.history).toBe(state.history);
  expect(result.state.history.history.length).toBe(state.history.history.length);
  expect(observationPendingDeposits(result.state)).toEqual(observationPendingDeposits(state));
  expect(result.chainState.kind).toBe("Open");
  expect(currentObservationChainState(result.state)).toEqual(initialChain);
});

// ---------------------------------------------------------------------------
// 7. Dijkstra parity: Init + Close observed identically to golden fields
// ---------------------------------------------------------------------------

test("Dijkstra block fixture: Init observed identically to Conway golden HeadOpened", () => {
  const dheadOut = new DijkstraTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  });
  const dtx = makeDijkstraTx({
    inputs: [SEED_REF],
    outputs: [dheadOut],
    mint: tokensUnderHeadPolicy(),
  });
  const bytes = dijkstraBlockBytesAt([dtx], 43n, 1n);
  const decoded = decodeBlockTransactions(bytes);
  expect(decoded.era).toBe("dijkstra");
  expect(decoded.slot).toBe(43n);
  const rawBlock = DijkstraBlock.fromCbor(bytes);
  const expectedTxId = hex(rawBlock.transactions[0]!.hashTx());
  const observedTx = decoded.transactions[0]!;
  expect(hex(observedTx.txId)).toBe(expectedTxId);
  expect(expectedTxId).not.toBe(hex(dtx.body.hash.toBuffer()));

  const point = pointOf(43n, 0xee);
  const state = initialObservationState({ network: NETWORK });
  const result = observeBlock(state, bytes, { point, timeHandle: TIME_HANDLE });
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("HeadOpened");
  const headOpened = input as typeof input & { kind: "HeadOpened" };
  expect(headOpened.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(hex(headOpened.headSeed.bytes)).toBe(hex(txInToHeadSeed(SEED_REF)));
  expect(headOpened.headParameters.contestationPeriod).toBe(10n);
  expect(headOpened.headParameters.depositPeriod).toBe(100_000_000_000_000n);
  expect(headOpened.headParameters.parties.map((p) => p.vkey)).toEqual(
    PARTIES.map((p) => p.vkey),
  );
  expect(headOpened.participants.map((p) => hex(p.bytes)).sort()).toEqual(PARTICIPANT_HEX);
  expect(headOpened.chainState.recordedAt).toEqual(point);
  expect(spendableKeys(headOpened.chainState)).toEqual([`${expectedTxId}#0`]);
  expect(result.chainState.kind).toBe("Open");
  if (result.chainState.kind !== "Open") throw new Error("expected Open");
  expect(result.chainState.datum.kind).toBe("Open");
});

test("Dijkstra block fixture: Close observed identically to Conway golden CloseObserved + Closed state", () => {
  const closed = closedDatumValue({
    snapshotNumber: 7n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [new Uint8Array(28).fill(0x66)],
  });
  const newDHead = new DijkstraTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closed,
  });
  const redeemer = closeRedeemer("CloseAny", {
    signatures: [SIG_A, SIG_B],
    accumulatorHash: hash32(0x11),
    appliedAccumulatorHash: hash32(0x22),
    decommitOutputsHash: hash32(0x33),
    commitOutputsHash: hash32(0x44),
  });
  const dtx = makeDijkstraTx({
    inputs: [HEAD_REF],
    outputs: [newDHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const bytes = dijkstraBlockBytesAt([dtx], 44n, 1n);
  const decoded = decodeBlockTransactions(bytes);
  expect(decoded.era).toBe("dijkstra");
  const rawBlock = DijkstraBlock.fromCbor(bytes);
  const expectedTxId = hex(rawBlock.transactions[0]!.hashTx());
  const observedTx = decoded.transactions[0]!;
  expect(hex(observedTx.txId)).toBe(expectedTxId);
  expect(expectedTxId).not.toBe(hex(dtx.body.hash.toBuffer()));

  // Generic head output fixture (same datum as the Conway Close fixture).
  const headOld = new TxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  } as never);
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromGeneric(HEAD_REF, headOld)],
    recordedAt: pointOf(15n, 0x15),
  };
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(44n, 0xef);
  const result = observeBlock(state, bytes, { point, timeHandle: TIME_HANDLE });
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("CloseObserved");
  const closeObserved = input as typeof input & { kind: "CloseObserved" };
  expect(closeObserved.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(closeObserved.snapshotNumber).toBe(7n);
  expect(closeObserved.contestationDeadlineMs).toBe(CLOSE_DEADLINE_MS);
  expect(closeObserved.contestationDeadline).toEqual(
    utcTimeFromPosixMillis(CLOSE_DEADLINE_MS),
  );
  expect(closeObserved.signatures.signatures.map(hex)).toEqual([hex(SIG_A), hex(SIG_B)]);
  expect(closeObserved.onChainTx.kind).toBe("OnCloseTx");
  expect(spendableKeys(closeObserved.chainState)).toEqual([`${expectedTxId}#0`]);
  expect(result.chainState.kind).toBe("Closed");
  if (result.chainState.kind !== "Closed") throw new Error("expected Closed");
  expect(result.chainState.contestationDeadlineMs).toBe(CLOSE_DEADLINE_MS);
});

test("Dijkstra block: continuing head output with a Plutus V4 reference script is dropped by hasRequiredOutput", () => {
  const closed = closedDatumValue({
    snapshotNumber: 8n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [],
  });
  const v4Script = Script.plutusV4(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));
  const newDHead = new DijkstraTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closed,
    refScript: v4Script,
  });
  const redeemer = closeRedeemer("CloseAny", {
    signatures: [SIG_A, SIG_B],
    accumulatorHash: hash32(0x11),
    appliedAccumulatorHash: hash32(0x22),
    decommitOutputsHash: hash32(0x33),
    commitOutputsHash: hash32(0x44),
  });
  const dtx = makeDijkstraTx({
    inputs: [HEAD_REF],
    outputs: [newDHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const bytes = dijkstraBlockBytesAt([dtx], 45n, 1n);
  const decoded = decodeBlockTransactions(bytes);
  const observedTx = decoded.transactions[0]!;
  expect(observedTx.outputs[0]!.refScript?.type).toBe(ScriptType.PlutusV4);

  const headOld = new TxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  } as never);
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromGeneric(HEAD_REF, headOld)],
    recordedAt: pointOf(15n, 0x15),
  };
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(45n, 0xf0);
  const result = observeBlock(state, bytes, { point, timeHandle: TIME_HANDLE });
  // Observer either observes a Close (dropped by guard) or NoHeadTx; either way
  // no ChainInput and the ChainState/history are untouched (no-op drop).
  expect(result.inputs).toEqual([]);
  expect(result.state.history).toBe(state.history);
  expect(currentObservationChainState(result.state)).toEqual(initialChain);
  expect(result.chainState.kind).toBe("Open");
  if (result.results[0]!.observation.tag === "Close") {
    expect(result.results[0]!.droppedReason).toBe("unsupported_observation_output");
    expect(result.results[0]!.onChainTx).toBeNull();
  } else {
    expect(result.results[0]!.observation.tag).toBe("NoHeadTx");
    expect(result.results[0]!.droppedReason).toBeNull();
  }
});

// ---------------------------------------------------------------------------
// 7b. Decrement / Contest / Fanout / PartialFanout / Recover classification
// ---------------------------------------------------------------------------

function payoutOut(address: Address, value: Value): ConwayTxOut {
  return new ConwayTxOut({ address, value });
}

test("Conway golden block: Decrement -> DecrementObserved with distributed UTxO", () => {
  const headOld = headConwayOut(openDatum(0n));
  const redeemer = decrementRedeemer({
    signatures: [SIG_A, SIG_B],
    snapshotNumber: 2n,
    numberOfDecommitOutputs: 2n,
    appliedAccumulatorHash: hash32(0xcc),
    commitOutputsHash: hash32(0xdd),
  });
  const payoutA = payoutOut(USER_ADDR, Value.lovelaces(1_800_000n));
  const payoutB = payoutOut(OTHER_ADDR, Value.lovelaces(900_000n));
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [headConwayOut(openDatum(1n)), payoutA, payoutB],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const txId = conwayTxIdHex(tx);
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromConway(HEAD_REF, headOld)],
    recordedAt: pointOf(15n, 0x15),
  };
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(31n, 0x31);
  const result = observeBlock(
    state,
    conwayBlockBytesAt([tx], 31n, 1n),
    { point, timeHandle: TIME_HANDLE },
  );
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("DecrementObserved");
  const dec = input as typeof input & { kind: "DecrementObserved" };
  expect(dec.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(dec.newVersion).toBe(1n);
  expect(dec.snapshotNumber).toBe(2n);
  expect(dec.signatures.signatures.map(hex)).toEqual([hex(SIG_A), hex(SIG_B)]);
  expect(depositedUtxoKeys({ deposited: dec.distributedUTxO })).toEqual(
    [`${txId}#1`, `${txId}#2`].sort(),
  );
  expect(dec.onChainTx.kind).toBe("OnDecrementTx");
  expect(spendableKeys(dec.chainState)).toEqual(
    [`${txId}#0`, `${txId}#1`, `${txId}#2`].sort(),
  );
  expect(result.chainState.kind).toBe("Open");
});

const CONTEST_DEADLINE_MS = 1_950_000_000_000n;

test("Conway golden block: Contest -> ContestObserved with contesters and new deadline", () => {
  const oldClosed = closedDatumValue({
    snapshotNumber: 1n,
    contestationDeadlineMs: 1_800_000_000_000n,
    contesters: [],
  });
  const headOld = headConwayOut(oldClosed);
  const pkA = new Uint8Array(28).fill(0x66);
  const pkB = new Uint8Array(28).fill(0x77);
  const newClosed = closedDatumValue({
    snapshotNumber: 4n,
    contestationDeadlineMs: CONTEST_DEADLINE_MS,
    contesters: [pkA, pkB],
  });
  const redeemer = contestRedeemer("ContestUsed", {
    signatures: [SIG_A],
    accumulatorHash: hash32(0x51),
    appliedAccumulatorHash: hash32(0x52),
    decommitOutputsHash: hash32(0x53),
    commitOutputsHash: hash32(0x54),
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [headConwayOut(newClosed)],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromConway(HEAD_REF, headOld)],
    recordedAt: pointOf(15n, 0x15),
  };
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(32n, 0x32);
  const result = observeBlock(
    state,
    conwayBlockBytesAt([tx], 32n, 1n),
    { point, timeHandle: TIME_HANDLE },
  );
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("ContestObserved");
  const contest = input as typeof input & { kind: "ContestObserved" };
  expect(contest.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(contest.snapshotNumber).toBe(4n);
  expect(contest.contestationDeadlineMs).toBe(CONTEST_DEADLINE_MS);
  expect(contest.contesters.map(hex)).toEqual([hex(pkA), hex(pkB)]);
  expect(contest.signatures.signatures.map(hex)).toEqual([hex(SIG_A)]);
  expect(contest.onChainTx.kind).toBe("OnContestTx");
  expect(result.chainState.kind).toBe("Closed");
  if (result.chainState.kind !== "Closed") throw new Error("expected Closed");
  expect(result.chainState.contestationDeadlineMs).toBe(CONTEST_DEADLINE_MS);
});

test("Conway golden block: Fanout -> FanoutObserved variant Fanout, Idle terminal state", () => {
  const headOld = headConwayOut(
    closedDatumValue({
      snapshotNumber: 5n,
      contestationDeadlineMs: CLOSE_DEADLINE_MS,
      contesters: [],
    }),
  );
  const payoutA = payoutOut(USER_ADDR, Value.lovelaces(1_200_000n));
  const payoutB = payoutOut(OTHER_ADDR, Value.lovelaces(2_300_000n));
  const redeemer = fanoutRedeemer({
    numberOfFanoutOutputs: 2n,
    proof: new Uint8Array(emptyAccumulatorCommitment()),
    crsRef: CRS_REF,
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [payoutA, payoutB],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const txId = conwayTxIdHex(tx);
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromConway(HEAD_REF, headOld)],
    recordedAt: pointOf(15n, 0x15),
  };
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(33n, 0x33);
  const result = observeBlock(
    state,
    conwayBlockBytesAt([tx], 33n, 1n),
    { point, timeHandle: TIME_HANDLE },
  );
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("FanoutObserved");
  const fanout = input as typeof input & { kind: "FanoutObserved" };
  expect(fanout.variant).toBe("Fanout");
  expect(fanout.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(fanout.onChainTx.kind).toBe("OnFanoutTx");
  expect(depositedUtxoKeys({ deposited: fanout.fanoutUTxO })).toEqual(
    [`${txId}#0`, `${txId}#1`].sort(),
  );
  expect(fanout.distributedOutputs).toEqual([]);
  expect(result.chainState.kind).toBe("Idle");
});

test("Conway golden block: PartialFanout -> FanoutObserved variant PartialFanout keeps the continuing head", () => {
  const closed = closedDatumValue({
    snapshotNumber: 5n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [],
  });
  const headOld = headConwayOut(closed);
  const continuing = headConwayOut(closed);
  const payout = payoutOut(USER_ADDR, Value.lovelaces(1_100_000n));
  const redeemer = partialFanoutRedeemer({
    numberOfPartialOutputs: 1n,
    crsRef: CRS_REF,
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [continuing, payout],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const txId = conwayTxIdHex(tx);
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromConway(HEAD_REF, headOld)],
    recordedAt: pointOf(15n, 0x15),
  };
  const state = initialObservationState({ network: NETWORK, initialChainState: initialChain });
  const point = pointOf(34n, 0x34);
  const result = observeBlock(
    state,
    conwayBlockBytesAt([tx], 34n, 1n),
    { point, timeHandle: TIME_HANDLE },
  );
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("FanoutObserved");
  const partial = input as typeof input & { kind: "FanoutObserved" };
  expect(partial.variant).toBe("PartialFanout");
  expect(partial.onChainTx.kind).toBe("OnPartialFanoutTx");
  expect(depositedUtxoKeys({ deposited: partial.distributedOutputs })).toEqual([`${txId}#1`]);
  expect(partial.fanoutUTxO).toEqual([]);
  expect(result.chainState.kind).toBe("Closed");
});

test("Conway golden block: Recover -> RecoverObserved + consumes pending deposit", () => {
  const depositKey = hex(DEPOSIT_INPUT_REF.id.toBuffer());
  const deposit: Deposit = {
    headId: new HeadId(HEAD_ID),
    deposited: [utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT)] as never,
    created: slotToUtcTime(250n, TIME_HANDLE),
    deadline: utcTimeFromPosixMillis(DEPOSIT_DEADLINE_MS),
    status: "Inactive",
  };
  const initialDeposits = new Map<string, TrackedDeposit>([
    [depositKey, { deposit, recordedAt: 5n, consumedAt: null }],
  ]);
  const initialChain: ChainStateAt = {
    spendableUTxO: [utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT)],
    recordedAt: pointOf(10n, 0x10),
  };
  const state = initialObservationState({
    network: NETWORK,
    initialChainState: initialChain,
    initialDeposits,
  });
  const tx = makeConwayTx({
    inputs: [DEPOSIT_INPUT_REF],
    outputs: [payoutOut(USER_ADDR, COMMIT_A_OUT.value)],
    redeemers: [{ tag: 0, index: 0, data: depositRedeemerData({ kind: "recover", count: 1n }) }],
  });
  const point = pointOf(25n, 0x25);
  const result = observeBlock(
    state,
    conwayBlockBytesAt([tx], 25n, 1n),
    { point, timeHandle: TIME_HANDLE },
  );
  expect(result.inputs.length).toBe(1);
  const input = result.inputs[0]!;
  expect(input.kind).toBe("RecoverObserved");
  const recover = input as typeof input & { kind: "RecoverObserved" };
  expect(recover.headId.toHex()).toBe(HEAD_ID_HEX);
  expect(hex(recover.recoveredTxId)).toBe(depositKey);
  expect(depositedUtxoKeys({ deposited: recover.recoveredUTxO })).toEqual(
    [`a1`.repeat(32) + `#0`],
  );
  expect(recover.onChainTx.kind).toBe("OnRecoverTx");
  expect(observationPendingDeposits(result.state).size).toBe(0);
  expect(result.state.deposits.get(depositKey)!.consumedAt).toBe(25n);
});

// ---------------------------------------------------------------------------
// 8. Query surface: registry UTxOs, head datum, pending deposits, pparams, genesis, time
// ---------------------------------------------------------------------------

test("query surface: registry UTxOs, head datum, pparams, genesis and slot-time conversion inputs", () => {
  const registry: ScriptRegistry = {
    headReference: {
      utxoRef: HEAD_REG_REF,
      resolved: new ConwayTxOut({
        address: USER_ADDR,
        value: Value.lovelaces(2_000_000n),
        refScript: hydraScripts().artifacts.head.script,
      }),
    },
    crsReference: {
      utxoRef: CRS_REG_REF,
      resolved: new ConwayTxOut({
        address: USER_ADDR,
        value: Value.lovelaces(2_000_000n),
        refScript: hydraScripts().artifacts.crs.script,
      }),
    },
  };
  const registryUtxos = scriptRegistryUTxO(registry);
  expect(registryUtxos.length).toBe(2);
  expect(registryUtxos.map((entry) => entry.utxoRef.toString().toLowerCase())).toEqual(
    [HEAD_REG_REF, CRS_REG_REF].map((ref) => ref.toString().toLowerCase()).sort(),
  );
  expect(scriptRegistryUTxO(null)).toEqual([]);

  const initTx = makeInitTx();
  const initTxId = conwayTxIdHex(initTx);
  const initState = initialObservationState({ network: NETWORK });
  const result = observeBlock(
    initState,
    conwayBlockBytesAt([initTx], 42n, 1n),
    { point: pointOf(42n, 0x42), timeHandle: TIME_HANDLE },
  );
  const current = currentObservationChainState(result.state);
  expect(current.spendableUTxO.length).toBe(1);

  // utxoOfThisHead selects the head-token output; findStateToken returns headId.
  expect(utxoOfThisHead(HEAD_ID_HEX, current.spendableUTxO).length).toBe(1);
  expect(utxoOfThisHead("00".repeat(28), current.spendableUTxO).length).toBe(0);
  expect(findStateTokenOfValue(current.spendableUTxO[0]!.resolved.value)).toEqual(HEAD_ID);

  const protocolParams = { foo: "pparams" };
  const query = queryChain({
    chainState: current,
    pendingDeposits: observationPendingDeposits(result.state),
    scriptRegistry: registry,
    protocolParams: protocolParams as never,
    genesis: GENESIS,
    seedTxIn: SEED_REF,
  });
  expect(query.chainStateAt).toEqual(current);
  expect(query.chainState.kind).toBe("Open");
  expect(query.head?.kind).toBe("Open");
  expect(query.head?.headId?.toHex()).toBe(HEAD_ID_HEX);
  expect(query.head?.seedTxIn?.toString().toLowerCase()).toBe(
    SEED_REF.toString().toLowerCase(),
  );
  expect(query.head?.output.utxoRef.toString().toLowerCase()).toBe(
    `${initTxId}#0`,
  );
  expect(query.pendingDeposits.size).toBe(0);
  expect(query.scriptRegistryUTxO.length).toBe(2);
  expect(query.protocolParams).toBe(protocolParams as never);
  expect(query.genesis).toBe(GENESIS);
  expect(query.timeHandle).toEqual(TIME_HANDLE);

  // Slot-time conversion inputs (genesis -> TimeHandle -> slot/POSIX/UTCTime).
  expect(timeHandleOfGenesis(null)).toBeNull();
  expect(timeHandleOfGenesis(GENESIS)).toEqual(TIME_HANDLE);
  expect(slotPosixMs(42n, TIME_HANDLE)).toBe(1_000_000n + 42n * 1000n);
  expect(slotChainTime(42n, TIME_HANDLE)).toEqual(utcTimeFromPosixMillis(1_042_000n));
  expect(chainTimeSlot(slotToUtcTime(42n, TIME_HANDLE), TIME_HANDLE)).toBe(42n);
  expect(chainTimeSlot(slotToUtcTime(43n, TIME_HANDLE), TIME_HANDLE)).toBe(43n);
  expect(chainTimePosixMs(slotToUtcTime(42n, TIME_HANDLE))).toBe(1_042_000n);
  expect(posixMsToChainTime(1_043_000n)).toEqual(slotToUtcTime(43n, TIME_HANDLE));

  // Unsynced period default = half contestation period.
  expect(defaultUnsyncedPeriod(10n)).toBe(5_000_000_000_000n);
  expect(defaultUnsyncedPeriod(100n)).toBe(50_000_000_000_000n);

  // Pending deposits query over a NodeState (built from HeadLogic state).
  expect(queryPendingDepositsFromNode(initState)).toBe(0);
});

function queryPendingDepositsFromNode(state: ReturnType<typeof initialObservationState>): number {
  // Records a deposit into a HeadLogic NodeState and reads pendingDeposits(node).
  // Kept local so the test does not depend on node IO.
  const node = {
    kind: "NodeCatchingUp" as const,
    headState: {
      kind: "Idle" as const,
      state: { kind: "IdleState" as const, chainState: currentObservationChainState(state) },
    },
    deposits: state.deposits,
    chainPointTime: { currentSlot: 42n, currentChainTime: slotToUtcTime(42n, TIME_HANDLE), drift: 0n },
  };
  return queryPendingDepositsNode(node as never).size;
}
