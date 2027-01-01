/**
 * Slice 21 gate: HeadLogic state model — CBOR / JSON codecs, aggregateNodeState
 * and pending-deposit helpers.
 *
 * Acceptance coverage:
 *  1. state roundtrip encode/decode equals the frozen upstream golden vectors
 *     (HeadState, NodeState, StateEvent, FinalizedHeadState + primitive states)
 *     and JSON encoding roundtrips those decoded states;
 *  2. aggregateNodeState (lifecycle phases, checkpoint restore, head filter,
 *     opening after finalization) and deposit registry helpers match ported
 *     upstream unit fixtures (Hydra.HeadLogic.MachineSpec / Hydra.NodeSpec);
 *  3. wrong field counts / shapes / tags and malformed JSON throw typed errors
 *     (WireFieldCountError, WireShapeError, WireTagError, HeadLogicShapeError).
 *
 * Research URLs in the slice prompt returned 404 (trailing backtick); upstream
 * sources were read from the pinned local checkout of cardano-scaling/hydra
 * @ 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0), matching the
 * frozen golden files.
 */
import { test, expect, describe } from "bun:test";

import {
  WireFieldCountError,
  WireShapeError,
  WireTagError,
  encodeWith,
} from "../src/wire/encoding";
import { HeadId, type HeadParameters } from "../src/wire/headTypes";
import { Party } from "../src/crypto/hydraKeys";
import { snapshot } from "../src/wire/snapshot";

import {
  HeadLogicShapeError,
  chainPoint,
  chainPointAtGenesis,
  chainPointSlot,
  chainSlot,
  chainStateSlot,
  initialChainTime,
  utcTime,
} from "../src/headLogic/types";
import type {
  ChainStateAt,
  Deposit,
  FanoutMode,
  StateChanged,
  TrackedDeposits,
} from "../src/headLogic/types";
import {
  aggregateNodeState,
  aggregateNodeStateEvents,
  canOpenHead,
  chainPointFromJson,
  chainPointTimeFromJson,
  chainPointTimeToJson,
  chainPointToJson,
  chainStateAtFromJson,
  chainStateAtToJson,
  consumeDeposit,
  decodeChainPointBytes,
  decodeChainPointList,
  decodeChainPointTimeList,
  decodeChainSlotList,
  decodeChainStateAtList,
  decodeDecommitInvalidReasonList,
  decodeDepositList,
  decodeDepositStatusList,
  decodeFanoutModeList,
  decodeFanoutProgressModeList,
  decodeHeadSeedList,
  decodeHeadStateBytes,
  decodeHeadStateJson,
  decodeHeadStateList,
  decodeHostList,
  decodeNodeStateBytes,
  decodeNodeStateJson,
  decodeNodeStateList,
  decodeOnChainIdList,
  decodeProtocolVersionList,
  decodeSeenSnapshotList,
  decodeStallReasonList,
  decodeSyncedStatusList,
  decodeTrackedDepositList,
  decodeUnsyncedPeriodList,
  decodeValidationErrorList,
  depositRetentionHorizon,
  depositsForHead,
  depositsForHeadWithoutFinalizedCommit,
  encodeChainPointList,
  encodeChainPointTimeList,
  encodeChainSlotList,
  encodeChainStateAtList,
  encodeDecommitInvalidReasonList,
  encodeDepositList,
  encodeDepositStatusList,
  encodeFanoutModeList,
  encodeFanoutProgressModeList,
  encodeHeadSeedList,
  encodeHeadState,
  encodeHeadStateJson,
  encodeHeadStateList,
  encodeHostList,
  encodeNodeState,
  encodeNodeStateJson,
  encodeNodeStateList,
  encodeOnChainIdList,
  encodeProtocolVersionList,
  encodeSeenSnapshotList,
  encodeStallReasonList,
  encodeSyncedStatusList,
  encodeTrackedDepositList,
  encodeUnsyncedPeriodList,
  encodeValidationErrorList,
  emptyCoordinatedHeadState,
  finalizedHead,
  getClosedState,
  getHeadParameters,
  headIdFromJson,
  headIdToJson,
  headIdOf,
  headSeedFromJson,
  headSeedToJson,
  headStateFromJson,
  headStateToJson,
  initNodeState,
  initialChainPointTime,
  nodeInSync,
  nodeStateFromJson,
  nodeStateToJson,
  pendingDeposits,
  recordDeposit,
  recordedSelectionMode,
  rollbackDeposits,
  syncedStatus,
  trackedFromPending,
} from "../src/headLogic/state";
import {
  decodeStateChanged,
  decodeStateEventBytes,
  decodeStateEventJson,
  decodeStateEventList,
  encodeStateEvent,
  encodeStateEventJson,
  encodeStateEventList,
  mkCheckpoint,
  stateEventFromJson,
  stateEventToJson,
} from "../src/headLogic/stateEvent";
import { FlatTokenReader } from "../src/headLogic/state";
import type { FinalizedSnapshot, HeadState, NodeState } from "../src/headLogic/state";

// ---------------------------------------------------------------------------
// Golden vector helpers (conformance/vectors/wire.json, frozen read-only)
// ---------------------------------------------------------------------------

interface WireVector {
  readonly path: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly base64: string;
}

const wireJson = JSON.parse(await Bun.file("conformance/vectors/wire.json").text()) as {
  files: readonly WireVector[];
};

function vector(fileStem: string): Uint8Array {
  const entry = wireJson.files.find((f) => f.path.endsWith(`/${fileStem}.cbor`));
  if (entry === undefined) throw new Error(`missing wire vector ${fileStem}.cbor`);
  const bytes = new Uint8Array(Buffer.from(entry.base64, "base64"));
  expect(bytes.length).toBe(entry.bytes);
  return bytes;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

type ErrorCtor = new (...args: any[]) => Error;

function expectError(fn: () => unknown, errorClass: ErrorCtor, message?: string): Error {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(errorClass);
    if (message !== undefined) expect((error as Error).message).toContain(message);
    return error as Error;
  }
  throw new Error(`expected ${errorClass.name} to be thrown, but nothing was thrown`);
}

const GOLDEN = {
  headState: vector("HeadState"),
  finalizedHeadState: vector("FinalizedHeadState"),
  nodeState: vector("NodeState"),
  stateEvent: vector("StateEvent"),
  seenSnapshot: vector("SeenSnapshot"),
  fanoutMode: vector("FanoutMode"),
  fanoutProgressMode: vector("FanoutProgressMode"),
  chainSlot: vector("ChainSlot"),
  chainPoint: vector("ChainPoint"),
  chainStateAt: vector("ChainStateAt"),
  chainPointTime: vector("ChainPointTime"),
  depositStatus: vector("DepositStatus"),
  deposit: vector("Deposit"),
  host: vector("Host"),
  protocolVersion: vector("ProtocolVersion"),
  stallReason: vector("StallReason"),
  validationError: vector("ValidationError"),
  decommitInvalidReason: vector("DecommitInvalidReason"),
  headSeed: vector("HeadSeed"),
  onChainId: vector("OnChainId"),
  syncedStatus: vector("SyncedStatus"),
  unsyncedPeriod: vector("UnsyncedPeriod"),
};

const primitiveGoldenCodecs: Array<{
  name: string;
  bytes: Uint8Array;
  decode: (b: Uint8Array) => unknown[];
  encode: (xs: any[]) => Uint8Array;
}> = [
  { name: "ChainSlot", bytes: GOLDEN.chainSlot, decode: decodeChainSlotList, encode: encodeChainSlotList },
  { name: "ChainPoint", bytes: GOLDEN.chainPoint, decode: decodeChainPointList, encode: encodeChainPointList },
  { name: "ChainStateAt", bytes: GOLDEN.chainStateAt, decode: decodeChainStateAtList, encode: encodeChainStateAtList },
  { name: "ChainPointTime", bytes: GOLDEN.chainPointTime, decode: decodeChainPointTimeList, encode: encodeChainPointTimeList },
  { name: "DepositStatus", bytes: GOLDEN.depositStatus, decode: decodeDepositStatusList, encode: encodeDepositStatusList },
  { name: "Deposit", bytes: GOLDEN.deposit, decode: decodeDepositList, encode: encodeDepositList },
  { name: "Host", bytes: GOLDEN.host, decode: decodeHostList, encode: encodeHostList },
  { name: "ProtocolVersion", bytes: GOLDEN.protocolVersion, decode: decodeProtocolVersionList, encode: encodeProtocolVersionList },
  { name: "StallReason", bytes: GOLDEN.stallReason, decode: decodeStallReasonList, encode: encodeStallReasonList },
  { name: "ValidationError", bytes: GOLDEN.validationError, decode: decodeValidationErrorList, encode: encodeValidationErrorList },
  {
    name: "DecommitInvalidReason",
    bytes: GOLDEN.decommitInvalidReason,
    decode: decodeDecommitInvalidReasonList,
    encode: encodeDecommitInvalidReasonList,
  },
  { name: "HeadSeed", bytes: GOLDEN.headSeed, decode: decodeHeadSeedList, encode: encodeHeadSeedList },
  { name: "OnChainId", bytes: GOLDEN.onChainId, decode: decodeOnChainIdList, encode: encodeOnChainIdList },
  { name: "FanoutMode", bytes: GOLDEN.fanoutMode, decode: decodeFanoutModeList, encode: encodeFanoutModeList },
  {
    name: "FanoutProgressMode",
    bytes: GOLDEN.fanoutProgressMode,
    decode: decodeFanoutProgressModeList,
    encode: encodeFanoutProgressModeList,
  },
  { name: "SeenSnapshot", bytes: GOLDEN.seenSnapshot, decode: decodeSeenSnapshotList, encode: encodeSeenSnapshotList },
  { name: "SyncedStatus", bytes: GOLDEN.syncedStatus, decode: decodeSyncedStatusList, encode: encodeSyncedStatusList },
  { name: "UnsyncedPeriod", bytes: GOLDEN.unsyncedPeriod, decode: decodeUnsyncedPeriodList, encode: encodeUnsyncedPeriodList },
];

// ---------------------------------------------------------------------------
// 1. Golden CBOR / JSON roundtrips
// ---------------------------------------------------------------------------

describe("golden state CBOR codecs", () => {
  for (const codec of primitiveGoldenCodecs) {
    test(`${codec.name}.cbor roundtrips byte-equal`, () => {
      const samples = codec.decode(codec.bytes);
      expect(samples.length).toBeGreaterThan(0);
      expect(hex(codec.encode(samples as any[]))).toBe(hex(codec.bytes));
    });
  }

  test("HeadState.cbor decodes all 5 life-cycle variants and re-encodes byte-equal", () => {
    const samples = decodeHeadStateList(GOLDEN.headState);
    expect(samples.map((s) => s.kind)).toEqual(["Idle", "Open", "Closed", "FanoutProgress", "Finalized"]);
    expect(hex(encodeHeadStateList(samples))).toBe(hex(GOLDEN.headState));

    // Single-record framing roundtrips for an Open sample (not wrapped in [..]).
    const open = samples[1]!;
    expect(open.kind).toBe("Open");
    if (open.kind === "Open") {
      expect(chainStateSlot(open.state.chainState)).toBe(16n);
      expect(headIdOf(open)).toEqual(open.state.headId);
      expect(headIdOf(open)!.equals(open.state.headId)).toBe(true);
    }
    const singleOpenBytes = encodeHeadState(open);
    expect(hex(encodeHeadState(decodeHeadStateBytes(singleOpenBytes)))).toBe(hex(singleOpenBytes));

    // Closed sample: readyToFanoutSent is the boolean f4/f5 field.
    const closed = samples[2]!;
    expect(closed.kind).toBe("Closed");
    if (closed.kind === "Closed") {
      expect(typeof closed.state.readyToFanoutSent).toBe("boolean");
      expect(getClosedState(closed)).toEqual(closed.state);
    }
    // Partial fanout sample carries on-chain datum + remaining/distributed outputs.
    const partial = samples[3]!;
    expect(partial.kind).toBe("FanoutProgress");
    if (partial.kind === "FanoutProgress") {
      expect(partial.state.fanoutDatum === "DatumClosed" || partial.state.fanoutDatum === "DatumFanoutProgress").toBe(true);
      expect(getClosedState(partial)).not.toBeNull();
    }
    // Finalized sample has no parameters.
    const fin = samples[4]!;
    expect(fin.kind).toBe("Finalized");
    expect(getHeadParameters(fin)).toBeNull();
  });

  test("FinalizedHeadState.cbor roundtrips byte-equal to the Finalized variant", () => {
    const samples = decodeHeadStateList(GOLDEN.finalizedHeadState);
    expect(samples).toHaveLength(1);
    expect(samples[0]!.kind).toBe("Finalized");
    expect(hex(encodeHeadStateList(samples))).toBe(hex(GOLDEN.finalizedHeadState));
    const single = decodeHeadStateBytes(encodeHeadState(samples[0]!));
    expect(single.kind).toBe("Finalized");
    expect(hex(encodeHeadState(single))).toBe(hex(encodeHeadState(samples[0]!)));
  });

  test("NodeState.cbor decodes both sync variants, deposits and chain point time, byte-equal", () => {
    const samples = decodeNodeStateList(GOLDEN.nodeState);
    expect(samples.map((n) => n.kind)).toEqual(["NodeInSync", "NodeCatchingUp"]);
    expect(syncedStatus(samples[0]!)).toBe("InSync");
    expect(syncedStatus(samples[1]!)).toBe("CatchingUp");
    expect(hex(encodeNodeStateList(samples))).toBe(hex(GOLDEN.nodeState));

    for (const sample of samples) {
      const bytes = encodeNodeState(sample);
      expect(hex(encodeNodeState(decodeNodeStateBytes(bytes)))).toBe(hex(bytes));
    }
  });

  test("StateEvent.cbor decodes all 41 golden events in constructor order, byte-equal", () => {
    const samples = decodeStateEventList(GOLDEN.stateEvent);
    expect(samples).toHaveLength(41);
    expect(samples.map((s) => s.eventId)).toEqual(Array.from({ length: 41 }, (_, i) => BigInt(i)));
    expect(samples.map((s) => s.stateChanged.kind)).toEqual([
      "NetworkConnected",
      "NetworkDisconnected",
      "PeerConnected",
      "PeerDisconnected",
      "NetworkVersionMismatch",
      "NetworkClusterIDMismatch",
      "NetworkBroadcastStalled",
      "NetworkBroadcastResumed",
      "HeadOpened",
      "TransactionReceived",
      "TransactionAppliedToLocalUTxO",
      "SnapshotRequestDecided",
      "SnapshotRequested",
      "PartySignedSnapshot",
      "SnapshotConfirmed",
      "DepositRecorded",
      "DepositActivated",
      "DepositExpired",
      "DepositRecovered",
      "CommitApproved",
      "CommitFinalized",
      "DecommitRecorded",
      "DecommitApproved",
      "DecommitInvalid",
      "DecommitFinalized",
      "HeadClosed",
      "HeadContested",
      "HeadIsReadyToFanout",
      "HeadFanoutInitiated",
      "HeadPartialFanoutSelected",
      "HeadFanoutReverted",
      "HeadFannedOut",
      "HeadPartialFannedOut",
      "ChainRolledBack",
      "TickObserved",
      "IgnoredHeadInitializing",
      "TxInvalid",
      "LocalStateCleared",
      "Checkpoint",
      "NodeUnsynced",
      "NodeSynced",
    ]);
    expect(hex(encodeStateEventList(samples))).toBe(hex(GOLDEN.stateEvent));

    const single = samples[0]!;
    const bytes = encodeStateEvent(single);
    expect(decodeStateEventBytes(bytes).eventId).toBe(single.eventId);
    expect(hex(encodeStateEvent(decodeStateEventBytes(bytes)))).toBe(hex(bytes));
  });
});

// ---------------------------------------------------------------------------
// JSON roundtrip of golden states
// ---------------------------------------------------------------------------

describe("golden state JSON roundtrips", () => {
  test("HeadState golden samples JSON encode/decode/re-encode identical", () => {
    const samples = decodeHeadStateList(GOLDEN.headState);
    for (const s of samples) {
      const json = headStateToJson(s);
      const back = headStateFromJson(json);
      expect(JSON.stringify(headStateToJson(back))).toBe(JSON.stringify(json));
      expect(hex(encodeHeadState(back))).toBe(hex(encodeHeadState(s)));
    }
  });

  test("NodeState golden samples JSON roundtrip", () => {
    const samples = decodeNodeStateList(GOLDEN.nodeState);
    for (const s of samples) {
      const json = nodeStateToJson(s);
      const back = nodeStateFromJson(json);
      expect(JSON.stringify(nodeStateToJson(back))).toBe(JSON.stringify(json));
      expect(hex(encodeNodeState(back))).toBe(hex(encodeNodeState(s)));
    }
  });

  test("StateEvent golden samples JSON roundtrip for every constructor", () => {
    const samples = decodeStateEventList(GOLDEN.stateEvent);
    for (const s of samples) {
      const json = stateEventToJson(s);
      const back = stateEventFromJson(json);
      expect(back.eventId).toBe(s.eventId);
      expect(back.time).toEqual(s.time);
      expect(JSON.stringify(stateEventToJson(back))).toBe(JSON.stringify(json));
      expect(hex(encodeStateEvent(back))).toBe(hex(encodeStateEvent(s)));
    }
  });

  test("SnapshotTransactionsRequested codec roundtrips CBOR and JSON (not in golden vector)", () => {
    const event = {
      eventId: 7n,
      time: utcTime(2027, 1, 0n),
      stateChanged: {
        kind: "SnapshotTransactionsRequested",
        snapshotNumber: 12n,
        transactionIds: [new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22)],
      },
    } as const;
    const bytes = encodeStateEvent(event);
    const cborBack = decodeStateEventBytes(bytes);
    expect(hex(encodeStateEvent(cborBack))).toBe(hex(bytes));
    expect(cborBack.stateChanged).toEqual(event.stateChanged);
    const json = stateEventToJson(event);
    const jsonBack = stateEventFromJson(json);
    expect(jsonBack.stateChanged).toEqual(event.stateChanged);
    expect(hex(encodeStateEvent(jsonBack))).toBe(hex(bytes));
  });

  test("stateEvent JSON string codec helpers mirror CBOR sample list", () => {
    const samples = decodeStateEventList(GOLDEN.stateEvent);
    const json = encodeStateEventJson(samples[38]!);
    expect(decodeStateEventJson(json).stateChanged.kind).toBe("Checkpoint");
    const roundtripped = decodeStateEventJson(encodeStateEventJson(samples[0]!));
    expect(roundtripped.stateChanged.kind).toBe("NetworkConnected");
    expect(hex(encodeStateEvent(decodeStateEventJson(encodeStateEventJson(samples[0]!))))).toBe(
      hex(encodeStateEvent(samples[0]!)),
    );
  });

  test("primitive JSON codecs roundtrip chain point, chain state, chain point time", () => {
    const cp = chainPoint(chainSlot(16102790), new Uint8Array(32).fill(0xab));
    expect(chainPointToJson(cp)).not.toBeNull();
    expect(chainPointFromJson(chainPointToJson(cp))).toEqual(cp);
    expect(chainPointSlot(cp)).toBe(16102790n);
    expect(chainPointFromJson(null)).toEqual(chainPointAtGenesis);

    const cs = chainStateAtFromJson({ spendableUTxO: [], recordedAt: null });
    expect(chainStateSlot(cs)).toBe(0n);
    expect(chainStateAtToJson(cs)).toEqual({ spendableUTxO: [], recordedAt: null });

    const cpt = {
      currentSlot: chainSlot(11),
      currentChainTime: utcTime(1864, 128, 3600000000000n),
      drift: -5000000000000n,
    };
    expect(chainPointTimeFromJson(chainPointTimeToJson(cpt))).toEqual(cpt);
  });

  test("head parameters / head id / head seed JSON roundtrip", () => {
    const party = new Party("25da12b1a890acf2f85dbbdedde118e491424a6199f410b55f93ed501c83a850");
    const params: HeadParameters = {
      contestationPeriod: 43200n,
      depositPeriod: 78255000000000000n,
      parties: [party],
    };
    const headId = HeadId.fromHex("01000101010001000001010101000001");
    const fakeOpen: HeadState = {
      kind: "Open",
      state: {
        kind: "OpenState",
        parameters: params,
        coordinatedHeadState: emptyCoordinatedHeadState(headId),
        chainState: chainStateAtFromJson({ spendableUTxO: [], recordedAt: null }),
        headId,
        headSeed: headSeedFromJson("0002040000030201000204000003020101"),
      },
    };
    const json = headStateToJson(fakeOpen);
    const back = headStateFromJson(json);
    expect(back.kind).toBe("Open");
    if (back.kind === "Open") {
      expect(back.state.parameters.contestationPeriod).toBe(43200n);
      expect(back.state.parameters.depositPeriod).toBe(78255000000000000n);
      expect(back.state.parameters.parties[0]!.vkey).toBe(party.vkey);
    }
    expect(headIdFromJson(headIdToJson(headId))).toEqual(headId);
    expect(headSeedFromJson(headSeedToJson(fakeOpen.state.headSeed))).toEqual(fakeOpen.state.headSeed);
  });
});

// ---------------------------------------------------------------------------
// 2. aggregateNodeState + deposit / pending-state fixtures
// ---------------------------------------------------------------------------

const HEAD_ID = HeadId.fromHex("01000101010001000001010101000001");
const OTHER_HEAD_ID = HeadId.fromHex("02000101010001000001010101000001");
const HEAD_SEED = headSeedFromJson("0002040000030201000204000003020101");
const PARTY = new Party("25da12b1a890acf2f85dbbdedde118e491424a6199f410b55f93ed501c83a850");
const PARAMS: HeadParameters = { contestationPeriod: 43200n, depositPeriod: 78255000000000000n, parties: [PARTY] };

function mkChainAt(slotValue: number | bigint): ChainStateAt {
  const slot = typeof slotValue === "number" ? BigInt(slotValue) : slotValue;
  return {
    spendableUTxO: [],
    recordedAt: slot === 0n ? null : chainPoint(chainSlot(slot), new Uint8Array(32).fill(0x11)),
  };
}

function txId(seed: number): Uint8Array {
  const bytes = new Uint8Array(32);
  bytes[0] = seed & 0xff;
  bytes[31] = seed === 0 ? 0 : 1;
  return bytes;
}

function depositFixture(status: "Inactive" | "Active" | "Expired" = "Active"): Deposit {
  return {
    headId: HEAD_ID,
    deposited: [],
    created: initialChainTime,
    deadline: initialChainTime,
    status,
  };
}

describe("aggregateNodeState (Hydra.Node.State / State.Node)", () => {
  test("initNodeState starts CatchingUp with Idle chain state and initial chain point time", () => {
    const cs = mkChainAt(5);
    const node = initNodeState(cs);
    expect(node.kind).toBe("NodeCatchingUp");
    expect(node.headState.kind).toBe("Idle");
    expect(syncedStatus(node)).toBe("CatchingUp");
    expect(node.deposits.size).toBe(0);
    expect(node.chainPointTime).toEqual(initialChainPointTime(cs));
    expect(node.chainPointTime.currentSlot).toBe(5n);
    expect(node.chainPointTime.currentChainTime).toEqual(initialChainTime);
    expect(node.chainPointTime.drift).toBe(0n);
  });

  test("HeadOpened opens, Closed -> ReadyToFanout -> FanoutProgress -> revert -> contest -> Finalized lifecycle", () => {
    let node: NodeState = initNodeState(mkChainAt(1));
    const events: StateChanged[] = [
      {
        kind: "HeadOpened",
        parameters: PARAMS,
        chainState: mkChainAt(1),
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
        parties: [PARTY],
      },
      { kind: "HeadClosed", headId: HEAD_ID, snapshotNumber: 0n, chainState: mkChainAt(2), contestationDeadline: utcTime(2027, 1, 0n) },
      { kind: "HeadIsReadyToFanout", headId: HEAD_ID },
      { kind: "HeadFanoutInitiated", headId: HEAD_ID, remainingOutputs: [] },
      { kind: "HeadFanoutReverted", headId: HEAD_ID },
      { kind: "HeadContested", headId: HEAD_ID, chainState: mkChainAt(3), contestationDeadline: utcTime(2027, 1, 100n), snapshotNumber: 0n },
      { kind: "HeadFannedOut", headId: HEAD_ID, finalizedOutputs: [], chainState: mkChainAt(4) },
    ];
    const phases: string[] = [node.headState.kind];
    for (const event of events) {
      node = aggregateNodeState(node, event);
      phases.push(node.headState.kind);
      if (event.kind === "HeadOpened") {
        expect(node.headState.kind).toBe("Open");
        if (node.headState.kind === "Open") {
          expect(node.headState.state.headId).toEqual(HEAD_ID);
          expect(node.headState.state.parameters.parties[0]!.vkey).toBe(PARTY.vkey);
        }
      } else if (event.kind === "HeadClosed") {
        expect(node.headState.kind).toBe("Closed");
        if (node.headState.kind === "Closed") {
          expect(node.headState.state.readyToFanoutSent).toBe(false);
          expect(node.headState.state.contestationDeadline).toEqual(event.contestationDeadline);
          expect(node.headState.state.unconfirmedSnapshot).toBeNull();
        }
      } else if (event.kind === "HeadIsReadyToFanout") {
        expect(node.headState.kind).toBe("Closed");
        if (node.headState.kind === "Closed") expect(node.headState.state.readyToFanoutSent).toBe(true);
      } else if (event.kind === "HeadFanoutInitiated") {
        expect(node.headState.kind).toBe("FanoutProgress");
        if (node.headState.kind === "FanoutProgress") {
          expect(node.headState.state.mode).toEqual({ kind: "AutoDrain" });
          expect(node.headState.state.fanoutDatum).toBe("DatumClosed");
          expect(node.headState.state.readyToFanoutSent).toBe(true);
        }
      } else if (event.kind === "HeadFanoutReverted") {
        expect(node.headState.kind).toBe("Closed");
        if (node.headState.kind === "Closed") expect(node.headState.state.readyToFanoutSent).toBe(true);
      } else if (event.kind === "HeadContested") {
        expect(node.headState.kind).toBe("Closed");
        if (node.headState.kind === "Closed") {
          expect(node.headState.state.chainState.recordedAt?.kind).toBe("ChainPoint");
          expect(node.headState.state.contestationDeadline).toEqual(event.contestationDeadline);
          expect(node.headState.state.readyToFanoutSent).toBe(true);
        }
      } else if (event.kind === "HeadFannedOut") {
        expect(node.headState.kind).toBe("Finalized");
        if (node.headState.kind === "Finalized") {
          expect(node.headState.state.headId).toEqual(HEAD_ID);
          // HeadClosed/HeadContested/HeadFannedOut chain states do not move
          // NodeState.chainPointTime; only HeadOpened/Tick/ChainRolledBack do.
          expect(node.chainPointTime.currentSlot).toBe(1n);
        }
      }
    }
    expect(phases).toEqual(["Idle", "Open", "Closed", "Closed", "FanoutProgress", "Closed", "Closed", "Finalized"]);
  });

  test("HeadPartialFannedOut records distributed outputs and datum FanoutProgress; mode selection is recorded", () => {
    let node = initNodeState(mkChainAt(1));
    node = aggregateNodeState(node, {
      kind: "HeadOpened",
      parameters: PARAMS,
      chainState: mkChainAt(1),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      parties: [PARTY],
    });
    node = aggregateNodeState(node, {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 1n,
      chainState: mkChainAt(2),
      contestationDeadline: utcTime(2027, 1, 0n),
    });
    const mode: FanoutMode = { kind: "AwaitingSelection" };
    const partialEvent: StateChanged = {
      kind: "HeadPartialFannedOut",
      headId: HEAD_ID,
      distributedOutputs: [],
      remainingOutputs: [],
      chainState: mkChainAt(3),
      mode,
    };
    node = aggregateNodeState(node, partialEvent);
    expect(node.headState.kind).toBe("FanoutProgress");
    if (node.headState.kind === "FanoutProgress") {
      expect(node.headState.state.fanoutDatum).toBe("DatumFanoutProgress");
      expect(node.headState.state.mode).toEqual({ kind: "AwaitingSelection" });
    }
    node = aggregateNodeState(node, { kind: "HeadFannedOut", headId: HEAD_ID, finalizedOutputs: [], chainState: mkChainAt(4) });
    expect(node.headState.kind).toBe("Finalized");
  });

  test("head filter drops events for a foreign HeadId and Checkpoint restores its state", () => {
    let node = initNodeState(mkChainAt(1));
    node = aggregateNodeState(node, {
      kind: "HeadOpened",
      parameters: PARAMS,
      chainState: mkChainAt(1),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      parties: [PARTY],
    });
    const before = node;
    expect(aggregateNodeState(node, { kind: "HeadIsReadyToFanout", headId: OTHER_HEAD_ID })).toEqual(before);
    node = aggregateNodeState(node, {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 0n,
      chainState: mkChainAt(2),
      contestationDeadline: utcTime(2027, 1, 0n),
    });
    const own = aggregateNodeState(node, { kind: "HeadIsReadyToFanout", headId: HEAD_ID });
    expect(own.headState.kind).toBe("Closed");
    if (own.headState.kind === "Closed") expect(own.headState.state.readyToFanoutSent).toBe(true);
    const checkpointState = initNodeState(mkChainAt(9));
    expect(aggregateNodeState(own, { kind: "Checkpoint", state: checkpointState })).toBe(checkpointState);
  });

  test("opening another Head after Finalized is allowed; the same HeadId is not", () => {
    const finalized = finalizedHead(HEAD_ID, mkChainAt(7));
    const node = nodeInSync(finalized, new Map(), initialChainPointTime(mkChainAt(7)));
    const same = aggregateNodeState(node, {
      kind: "HeadOpened",
      parameters: PARAMS,
      chainState: mkChainAt(8),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      parties: [PARTY],
    });
    expect(same).toEqual(node);
    expect(canOpenHead(finalized, HEAD_ID)).toBe(false);
    expect(canOpenHead(finalized, OTHER_HEAD_ID)).toBe(true);
    const other = aggregateNodeState(node, {
      kind: "HeadOpened",
      parameters: PARAMS,
      chainState: mkChainAt(8),
      headId: OTHER_HEAD_ID,
      headSeed: HEAD_SEED,
      parties: [PARTY],
    });
    expect(other.headState.kind).toBe("Open");
    if (other.headState.kind === "Open") expect(other.headState.state.headId).toEqual(OTHER_HEAD_ID);
  });

  test("NodeSynced switches to NodeInSync with observed slot/time/drift; NodeUnsynced back", () => {
    const node = initNodeState(mkChainAt(1));
    const synced = aggregateNodeState(node, {
      kind: "NodeSynced",
      chainSlot: chainSlot(12),
      chainTime: utcTime(2027, 1, 4500000000000n),
      drift: 4500000000000n,
    });
    expect(synced.kind).toBe("NodeInSync");
    expect(synced.chainPointTime).toEqual({
      currentSlot: 12n,
      currentChainTime: utcTime(2027, 1, 4500000000000n),
      drift: 4500000000000n,
    });
    const unsynced = aggregateNodeState(synced, {
      kind: "NodeUnsynced",
      chainSlot: chainSlot(13),
      chainTime: utcTime(2027, 1, 5000000000000n),
      drift: -5000000000000n,
    });
    expect(unsynced.kind).toBe("NodeCatchingUp");
    expect(unsynced.chainPointTime.drift).toBe(-5000000000000n);
  });

  test("TickObserved advances currentSlot/currentChainTime without changing drift", () => {
    const node = nodeInSync(initNodeState(mkChainAt(1)).headState, new Map(), {
      currentSlot: 1n,
      currentChainTime: initialChainTime,
      drift: 123n,
    });
    const ticked = aggregateNodeState(node, {
      kind: "TickObserved",
      chainPoint: chainPoint(chainSlot(9), new Uint8Array(32).fill(0x22)),
      chainTime: utcTime(2027, 3, 7n),
    });
    expect(ticked.chainPointTime.currentSlot).toBe(9n);
    expect(ticked.chainPointTime.drift).toBe(123n);
    expect(ticked.chainPointTime.currentChainTime).toEqual(utcTime(2027, 3, 7n));
  });

  test("recordedSelectionMode auto-drains only when DatumClosed and selection equals remaining outputs", () => {
    expect(recordedSelectionMode("DatumClosed", [], [])).toEqual({ kind: "AutoDrain" });
    expect(recordedSelectionMode("DatumFanoutProgress", [], [])).toEqual({ kind: "DistributingSelection", selection: [] });
  });

  test("aggregateNodeStateEvents folds a sequence identically to repeated aggregateNodeState", () => {
    const node = initNodeState(mkChainAt(1));
    const events: StateChanged[] = [
      { kind: "NetworkConnected" },
      { kind: "PeerConnected", peer: { hostname: "127.0.0.1", port: 5001 } },
      { kind: "NodeSynced", chainSlot: chainSlot(2), chainTime: initialChainTime, drift: 0n },
    ];
    expect(aggregateNodeStateEvents(node, events)).toEqual(events.reduce((n, e) => aggregateNodeState(n, e), node));
  });
});

describe("deposit registry helpers and events (Hydra.Node.State / Deposit)", () => {
  const s0 = initNodeState(mkChainAt(0));
  const record = (slot: bigint, seed: number): NodeState => recordDeposit(chainSlot(slot), txId(seed), depositFixture(), s0);

  test("record adds a tracked deposit at the observed slot and pendingDeposits exposes it", () => {
    const observed = record(1n, 1);
    const key = hex(txId(1));
    const tracked = observed.deposits.get(key);
    expect(tracked).toBeDefined();
    expect(tracked!.deposit.status).toBe("Active");
    expect(tracked!.recordedAt).toBe(1n);
    expect(tracked!.consumedAt).toBeNull();
    expect(pendingDeposits(observed).size).toBe(1);
    expect(pendingDeposits(observed).get(key)!.status).toBe("Active");
  });

  test("consumed deposit is no longer pending; rollback re-surfaces it by slot semantics", () => {
    const observed = record(1n, 1);
    const consumed = consumeDeposit(chainSlot(10), txId(1), observed);
    expect(pendingDeposits(consumed).size).toBe(0);
    expect(consumed.deposits.get(hex(txId(1)))!.consumedAt).toBe(10n);
    expect(pendingDeposits(rollbackDeposits(chainSlot(9), consumed)).size).toBe(1);
    expect(pendingDeposits(rollbackDeposits(chainSlot(10), consumed)).size).toBe(0);
  });

  test("rollbackDeposits drops deposits recorded after the rolled-back slot", () => {
    const s1 = record(5n, 1);
    expect(pendingDeposits(rollbackDeposits(chainSlot(4), s1)).size).toBe(0);
    expect(pendingDeposits(rollbackDeposits(chainSlot(5), s1)).size).toBe(1);
  });

  test("prunes consumed deposits beyond the retention horizon, keeping unconsumed ones", () => {
    const horizon = depositRetentionHorizon;
    let node = record(1n, 1);
    node = recordDeposit(chainSlot(1), txId(2), depositFixture(), node);
    node = consumeDeposit(chainSlot(2), txId(1), node);
    node = recordDeposit(chainSlot(horizon + 100n), txId(3), depositFixture(), node);
    // txId(1) consumed at 2 <= (horizon+100)-horizon=100 -> pruned; txId2 and txId3 stay.
    expect([...node.deposits.keys()].sort()).toEqual([hex(txId(2)), hex(txId(3))].sort());
    expect(node.deposits.has(hex(txId(1)))).toBe(false);
  });

  test("rollback deeper than horizon cannot resurface a pruned deposit", () => {
    const horizon = depositRetentionHorizon;
    let node = record(1n, 1);
    node = consumeDeposit(chainSlot(3), txId(1), node);
    node = recordDeposit(chainSlot(horizon + 100n), txId(2), depositFixture(), node);
    // txId(1) consumedAt 3 pruned when recording at horizon+100; rollback to 2 -> txId2 recorded later dropped.
    expect(pendingDeposits(rollbackDeposits(chainSlot(2), node)).size).toBe(0);
  });

  test("trackedFromPending sets recordedAt 0 and unconsumed; pendingDeposits ignores consumed", () => {
    const pending = new Map([[hex(txId(7)), depositFixture()]]);
    const tracked = trackedFromPending(pending);
    const rec = tracked.get(hex(txId(7)))!;
    expect(rec.recordedAt).toBe(0n);
    expect(rec.consumedAt).toBeNull();
    const node = nodeInSync(initNodeState(mkChainAt(0)).headState, tracked, initialChainPointTime(mkChainAt(0)));
    expect(pendingDeposits(node).size).toBe(1);
    const consumed = consumeDeposit(chainSlot(1), txId(7), node);
    expect(pendingDeposits(consumed).size).toBe(0);
  });

  test("depositsForHead filters by headId; depositsForHeadWithoutFinalizedCommit drops finalized deposit tx", () => {
    const pending = new Map([
      [hex(txId(1)), { ...depositFixture(), headId: HEAD_ID }],
      [hex(txId(2)), { ...depositFixture(), headId: OTHER_HEAD_ID }],
    ]);
    const ours = depositsForHead(HEAD_ID, pending);
    expect([...ours.keys()]).toEqual([hex(txId(1))]);
    const snap = snapshot({
      headId: HEAD_ID,
      version: 1n,
      number: 1n,
      confirmed: [],
      utxo: [],
      utxoToCommit: [],
      depositTxId: txId(1),
      utxoToDecommit: null,
    });
    const confirmedSnapshot = { kind: "ConfirmedSnapshot" as const, snapshot: snap, signatures: { signatures: [] } };
    const finalizedCommit: FinalizedSnapshot = {
      kind: "FinalizedSnapshot",
      snapshot: confirmedSnapshot,
      observedAtSlot: chainSlot(3),
    };
    const open = {
      kind: "OpenState" as const,
      parameters: PARAMS,
      coordinatedHeadState: {
        ...emptyCoordinatedHeadState(HEAD_ID),
        confirmedSnapshot,
        version: 1n,
        finalizedCommit,
      },
      chainState: mkChainAt(3),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
    };
    expect(depositsForHeadWithoutFinalizedCommit(open, pending).size).toBe(0);
  });

  test("deposit events update registry status, consumption and rollback through aggregateNodeState", () => {
    let node = initNodeState(mkChainAt(1));
    node = aggregateNodeState(node, { kind: "NodeSynced", chainSlot: chainSlot(1), chainTime: initialChainTime, drift: 0n });
    const deposited = depositFixture("Inactive");
    node = aggregateNodeState(node, {
      kind: "DepositRecorded",
      chainState: mkChainAt(1),
      headId: HEAD_ID,
      depositTxId: txId(7),
      deposited: deposited.deposited,
      created: deposited.created,
      deadline: deposited.deadline,
    });
    const key = hex(txId(7));
    expect(node.deposits.get(key)!.deposit.status).toBe("Inactive");
    expect(node.deposits.get(key)!.recordedAt).toBe(1n);
    expect(pendingDeposits(node).size).toBe(1);

    const active = { ...deposited, status: "Active" as const };
    node = aggregateNodeState(node, { kind: "DepositActivated", depositTxId: txId(7), chainTime: initialChainTime, deposit: active });
    expect(node.deposits.get(key)!.deposit.status).toBe("Active");

    const expired = { ...deposited, status: "Expired" as const };
    node = aggregateNodeState(node, { kind: "DepositExpired", depositTxId: txId(7), chainTime: initialChainTime, deposit: expired });
    expect(node.deposits.get(key)!.deposit.status).toBe("Expired");
    expect(pendingDeposits(node).size).toBe(1);

    node = aggregateNodeState(node, {
      kind: "DepositRecovered",
      chainState: mkChainAt(3),
      headId: HEAD_ID,
      depositTxId: txId(7),
      recovered: deposited.deposited,
    });
    expect(node.deposits.get(key)!.deposit.status).toBe("Expired");
    expect(node.deposits.get(key)!.consumedAt).toBe(3n);
    expect(pendingDeposits(node).size).toBe(0);

    node = aggregateNodeState(node, { kind: "ChainRolledBack", chainState: mkChainAt(2) });
    expect(node.deposits.get(key)!.consumedAt).toBeNull();
    expect(pendingDeposits(node).size).toBe(1);

    node = aggregateNodeState(node, { kind: "ChainRolledBack", chainState: mkChainAt(0) });
    expect(node.deposits.size).toBe(0);
    expect(pendingDeposits(node).size).toBe(0);
  });

  test("mkCheckpoint builds a Checkpoint StateEvent and aggregateNodeState restores it", () => {
    const node = initNodeState(mkChainAt(4));
    const ev = mkCheckpoint(node, 17n, utcTime(2027, 1, 999n));
    expect(ev.eventId).toBe(17n);
    expect(ev.stateChanged.kind).toBe("Checkpoint");
    const json = stateEventToJson(ev);
    expect(stateEventFromJson(json).stateChanged.kind).toBe("Checkpoint");
    expect(aggregateNodeState(initNodeState(mkChainAt(1)), ev.stateChanged)).toBe(node);
  });
});

// ---------------------------------------------------------------------------
// 3. typed errors on wrong field counts / shapes / tags / JSON
// ---------------------------------------------------------------------------

function decodeStateChangedFromBytes(bytes: Uint8Array): StateChanged {
  const reader = new FlatTokenReader(bytes);
  const value = decodeStateChanged(reader, "StateChanged");
  expect(reader.isEmpty()).toBe(true);
  return value;
}

describe("typed decode errors", () => {
  test("truncated golden prefix throws WireFieldCountError", () => {
    expectError(() => decodeHeadStateBytes(GOLDEN.headState.subarray(1, 4)), WireFieldCountError);
    expectError(() => decodeChainPointBytes(GOLDEN.chainPoint.subarray(1, 3)), WireFieldCountError);
    expectError(() => decodeStateChangedFromBytes(encodeWith((w) => w.text("NetworkConnected")).subarray(0, 2)), WireFieldCountError);
  });

  test("unknown constructor tag throws WireTagError", () => {
    expectError(() => decodeHeadStateBytes(encodeWith((w) => w.text("Nope"))), WireTagError, "HeadState");
    const badEvent = encodeWith((w) => {
      w.text("StateEvent");
      w.uint(0n);
      w.text("BogusEvent");
    });
    expectError(() => decodeStateEventBytes(badEvent), WireTagError, "BogusEvent");
  });

  test("wrong hash byte length in ChainPoint throws WireFieldCountError (32 expected)", () => {
    const badPoint = encodeWith((w) => {
      w.text("ChainPoint");
      w.uint(1n);
      w.bytes(new Uint8Array(31));
    });
    expectError(() => decodeChainPointBytes(badPoint), WireFieldCountError, "32");
  });

  test("wrong CBOR major type for ChainPoint tag throws WireShapeError", () => {
    const bad = encodeWith((w) => {
      w.beginIndefArray();
      w.endIndefArray();
    });
    expectError(() => decodeChainPointBytes(bad), WireShapeError);
  });

  test("Maybe Snapshot with two entries throws WireFieldCountError", () => {
    const bad = encodeWith((w) => {
      w.text("SnapshotConfirmed");
      w.text("UnsafeHeadId");
      w.bytes(new Uint8Array(16).fill(1));
      w.arrayHeader(2);
      w.uint(0n);
      w.uint(0n);
    });
    expectError(() => decodeStateChangedFromBytes(bad), WireFieldCountError, "Maybe");
  });

  test("malformed JSON state shapes throw HeadLogicShapeError", () => {
    expectError(
      () => decodeStateEventJson({ eventId: 1, stateChanged: { tag: "NotAThing" }, time: "2027-01-01T00:00:00Z" }),
      HeadLogicShapeError,
    );
    expectError(() => decodeStateEventJson({ eventId: 1 }), HeadLogicShapeError);
    expectError(() => decodeHeadStateJson({ tag: "Open" }), HeadLogicShapeError);
    expectError(() => decodeNodeStateJson({ tag: "NotASyncState" }), HeadLogicShapeError);
    expectError(() => decodeHeadStateJson({ tag: "Closed", parameters: {}, confirmedSnapshot: {}, readyToFanoutSent: "yes" }), HeadLogicShapeError);
    expectError(() => decodeStateEventJson(JSON.stringify({ eventId: "nope", stateChanged: { tag: "NetworkConnected" }, time: "2027-01-01T00:00:00Z" })), HeadLogicShapeError);
  });

  test("HeadLogicShapeError is exported typed error class", () => {
    const err = new HeadLogicShapeError("boom");
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe("HeadLogicShapeError");
  });
});
